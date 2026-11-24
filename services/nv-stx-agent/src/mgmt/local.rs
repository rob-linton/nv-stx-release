//! `agent.mgmt.local` (SEAM-12 0x0002; SEAM-17 §3.10.4, §3.10.5; WP-D0-05 S1.5 PR-2): the uid-0 Unix socket and its
//! routes, `POST /local/v1/node/claim`, `POST /local/v1/node/claim-info` (no body: renews the claim secret and returns
//! it once with the `MK` SPKI SHA-256, its J1 `mgt.claim.renewed` record in the renewal's batch) and (S1.8 task 2)
//! `GET /local/v1/development`, the read-only development-mode view, `GET /local/v1/readiness` (the supervision
//! profile's readiness probe, uid 0; the body of `GET /v1/readiness`), and (WP-D1-01 S2.1) the console unregister
//! `DELETE /v1/system/console-bindings/{binding_id}` ([`super::console::ConsoleHost::unregister`]; a non-root peer gets
//! 403 `MGT_LOCAL_ONLY_OPERATION`, not audited, as on the status route), and (S5.16 task 5) the console credential
//! revoke `POST /v1/system/console-bindings/{binding_id}/credentials/revoke` ([`super::console::ConsoleHost::revoke`],
//! the same gate). All are local-only: the TLS listeners have no
//! such route. A non-root peer on the status route gets 403 `MGT_LOCAL_ONLY_OPERATION` and is not audited (no MGT
//! audit_code names the route yet; residual in the PR body). The mode changes only on `agent.admin.local`
//! ([`super::admin`]): any method on `/local/v1/development/enable` or `/disable` here, from any peer (uid 0 or not),
//! gets the concealed 404 an unknown route gets, then (after the answer) a `dev.mode.refused` record, action 5 or 6 by
//! path, actor the peer as `agent.admin.local` records it (WP-D1-04 task 6). Its volume is bounded by the refusal fold
//! keyed by (uid, action): at most one record per key per 60 s window, at most 1,024 keys plus one overflow key. The
//! kind has no `suppressed` field, so the repeats a window folds are counted in no record.
//!
//! - **Socket.** `<runtime_dir>/agent/mgmt.sock` (SEAM-19 §3.9), mode 0660. A live socket at the path is never stolen
//!   (the start fails); a stale one (nothing accepts) is replaced.
//! - **Peer.** The peer is the accepted socket's `SO_PEERCRED` uid, never a header, body field or group: uid 0 is
//!   `node-root` and the only proof the claim takes (`ClaimProof::LocalRoot`).
//! - **Connections** (SEAM-17 §3.10.5): at most [`MAX_CONNECTIONS`]; a non-root uid at most [`MAX_PER_UID`], non-root
//!   peers together at most [`MAX_NON_ROOT`], so one slot is always free for uid 0. Over the cap the connection is
//!   closed at accept with nothing rendered.
//! - **Framing.** One request per connection, all of it within [`REQUEST_DEADLINE`] of accept (else closed, nothing
//!   rendered). Head at most [`MAX_HEAD_BYTES`] (400 `ERR_LIMIT_EXCEEDED`), body by `Content-Length` only, at most
//!   [`MAX_BODY_BYTES`] (413 `ERR_LIMIT_EXCEEDED`); `Transfer-Encoding`, `Expect`, a missing `Content-Length`, a
//!   malformed line or header, and bytes after the body are 400 `ERR_MALFORMED_MESSAGE`.
//! - **Order on the claim route** (CT-MGT-77): head refusals for every peer, then a non-root peer gets 403
//!   `MGT_LOCAL_ONLY_OPERATION` before its body is read, then everything else for uid 0 only.
//!
//! - **Audit** (WP-D0-11, [`super::claim_audit`]): the consume batch carries its J1 `mgt.session.bootstrap_consumed`
//!   record, and a non-root peer's refusal writes `mgt.local_only.refused`, folded per uid, after the answer.
//!
//! Residuals of this slice (in the PR body): the `0x0040` operation and `0x0042` idempotency record are not in the
//! consume batch yet (S4c-2 codecs), so a retry with the same key is not replayed and `secret_not_replayed`/409 are not
//! served; the socket group `nvstx-admin`; sessions live in memory (OD-AUZ-05, XO ruling Q2). A clean
//! stop writes the refusal fold's outstanding counts ([`ClaimHost::flush_refusals`]).

use std::borrow::Cow;
use std::collections::HashMap;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_auth::AuthError;
use nv_stx_auth::local::{LoginName, PasswordPolicy, SecretBytes, StoreError};
use nv_stx_auth::node::bootstrap::{Bootstrap, BootstrapEvent, BootstrapStore, ClaimProof};
use nv_stx_auth::node::journal::NODE_ADMIN_ROLE;
use nv_stx_auth::realm::Audience;
use nv_stx_auth::session::{
    Assurance, MemSessionStore, NodeLifetimes, PrincipalStanding, Restriction, RevokeReason,
    Sessions, VerifiedSession,
};
use nv_stx_errors::map::problem::{
    CONCEALED_CODES, FieldError, Problem, ProblemReconcile, ProblemReconcileKind, ProblemRetry,
    http_status_for,
};
use nv_stx_errors::{ErrorCode, ErrorKind, auz, err, md, mgt, registry};
use nv_stx_mgmt_api::auth::{
    ClaimInfoResponse, ClaimRequest, ClaimResponse, LOCAL_CLAIM_INFO_PATH, LOCAL_CLAIM_PATH,
    LoginResponse, PrincipalRef, Secret, SessionView, WARNING_LOGIN_REQUIRED, WarningView,
};
use nv_stx_mgmt_api::meta::Rfc3339Millis;
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{CredentialId, EnrollmentClaimId, NodeId, PrincipalId, RealmId, RequestId};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixListener;

use super::listener::{OsEntropy, mint_request_id, request_line};
use crate::bootstrap_store::JournalBootstrapStore;

/// Connections at once (SEAM-17 §3.10.5).
pub(crate) const MAX_CONNECTIONS: usize = 16;
/// Connections of one non-root uid.
pub(crate) const MAX_PER_UID: usize = 4;
/// Connections of all non-root uids together (one slot stays free for uid 0).
pub(crate) const MAX_NON_ROOT: usize = 15;
/// The whole request must arrive within this time of accept.
pub(crate) const REQUEST_DEADLINE: Duration = Duration::from_secs(10);
/// The request-head cap.
pub(crate) const MAX_HEAD_BYTES: usize = 64 * 1024;
/// The request-body cap.
pub(crate) const MAX_BODY_BYTES: usize = 16 * 1024;
/// The socket file under the runtime directory (SEAM-19 §3.9).
pub(crate) const SOCKET: &str = "agent/mgmt.sock";
/// The production runtime directory (SEAM-19 §3.9). A `bed-probe-root` build uses `<state root>/run` instead.
pub(crate) const PRODUCTION_RUNTIME_DIR: &str = "/run/nv-stx";
/// `nv-stxctl development status` (SEAM-17 §3.18.2): uid 0 only, read-only.
pub(crate) const DEVELOPMENT_STATUS_PATH: &str = "/local/v1/development";
/// `GET /local/v1/readiness` (S0.8 WP-M0-08 task 7, card row 32's C3 finding): the readiness probe the shipped
/// supervision profile names (`core.readiness`, SEAM-19 §3.7), the body `GET /v1/readiness` answers on `agent.mgmt`
/// (`session::readiness_body`, one builder). Node-root only, as every `/local/v1/*` route (SEAM-17 OD-MGT-13): the
/// supervision tooling that reads the profile runs as root.
pub(crate) const READINESS_PATH: &str = "/local/v1/readiness";
/// The factor bit of a uid-0 peer on this socket (SEAM-14 §3.6 `FactorSet` bit 3, `local_peer`).
const FACTOR_LOCAL_PEER: u16 = 1 << 3;

/// SEAM-14 §3.6 `FactorSet` bit 1, `public_key` (the bit the reference provider reports, `nv_stx_auth::provider`).
const FACTOR_PUBLIC_KEY: u16 = 1 << 1;

/// What `GET /v1/system/nodes/{node_id}/topology` reads (SEAM-11 §3.6): node.toml's `instance_id` and `[topology]`
/// table, as loaded at start, and the build's deployment profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NodeTopologySource {
    /// node.toml's `instance_id`: the card's label (served as `instance_label`), not a SEAM-02 `InstanceId`.
    pub(crate) instance_label: String,
    /// The deployment profile of this build (the admitted platform facts').
    pub(crate) deployment_profile: nv_stx_package::DeploymentProfile,
    /// node.toml's `[topology]` tags; absent tags stay `None`.
    pub(crate) tags: nv_stx_config::bootstrap::Topology,
}

/// A refused login's fold key: the listener it arrived on and the throttle's source key.
pub(crate) type LoginFoldKey = (super::session_audit::LoginListener, Vec<u8>);

/// What the claim route needs: the node realm's claim and accounts over the host journal, and the in-memory sessions.
pub(crate) struct ClaimHost {
    bootstrap: Bootstrap<JournalBootstrapStore>,
    pub(crate) store: JournalBootstrapStore,
    pub(crate) sessions: Sessions<MemSessionStore>,
    pub(crate) node: NodeId,
    pub(crate) realm: RealmId,
    policy: PasswordPolicy,
    /// The node realm's local login (S1.5 PR-3): the authenticator over the same store, and its attempt throttle.
    pub(crate) node_login: super::session::NodeLogin,
    /// The product realm's login on `agent.mgmt.cluster` (S1.17 task 4; S1.18 issuer: `cluster_login::ProductLogin`,
    /// over storage's SCC). Unset until the start-time realm confirm (`super::realm_confirm`, S1.18 wiring) has the
    /// realm storage confirmed from its own bootstrap statement, so a `Cluster` login fails closed until then (SEAM-14
    /// INV-AUZ-04). Tests attach one.
    pub(crate) product_login: super::session::ProductLoginSlot,
    /// The packages store behind the upload routes (S1.7 PR-1); `None` when it could not be opened at start.
    pub(crate) packages: Option<Arc<super::package::PackageHost>>,
    /// The footprint report's host behind `GET /v1/system/footprint` (EX-D0-11); `None` until attached.
    pub(crate) footprint: Option<Arc<crate::footprint::FootprintHost>>,
    /// The system-scope metric source behind `GET /v1/system/metrics` (S4.22 step 2); `None` until attached, and the
    /// route answers 503, never an empty exposition.
    pub(crate) metrics: Option<Arc<dyn super::metrics_read::SystemMetricSource>>,
    /// The lb's per-namespace S3 request metrics, fetched over its SCC (S4.22 task 2 slice 1b, ruling R10); `None`
    /// until attached. Never part of `metrics` (SEAM-18 INV-TEL-09/-10); no route reads it before slices 2-3.
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "S4.22 slices 2-3 serve the namespace exposition routes"
        )
    )]
    pub(crate) ns_metrics: Option<Arc<super::ns_metrics::NamespaceMetricStore>>,
    /// The stored export-sink configuration behind `GET`/`PUT /v1/system/observability/config` (S4.22 S1); `None`
    /// until attached or when its journal history did not fold, and both routes then answer
    /// `ERR_DEPENDENCY_UNAVAILABLE`.
    pub(crate) observability: Option<Arc<super::observability_store::ObservabilityHost>>,
    /// The applied desired configuration behind `GET /v1/system/config`, its export and `POST /v1/system/config/apply`
    /// (S1.6 part 3), opened over the journal with the host; `None` when its `0x8081` history did not fold, and the
    /// three routes then answer `ERR_DEPENDENCY_UNAVAILABLE` (never generation "0").
    pub(crate) desired: Option<Arc<super::desired_config::DesiredConfigHost>>,
    /// The storage service's webhook-file deliveries behind `PUT /v1/system/config/webhook-files/{webhook_file_name}`
    /// (CP-001 / S4.23 T2 (b) P1); `None` until attached, and the route then answers `ERR_DEPENDENCY_UNAVAILABLE`.
    pub(crate) webhook_files: Option<Arc<super::webhook_files::WebhookFiles>>,
    /// The start of each built-in alert's current state behind `GET /v1/system/observability/alerts` (S4.22 S6), in
    /// memory only.
    pub(crate) alert_clock: super::alerts::AlertClock,
    /// The platform resource-ownership registry behind `GET /v1/system/nodes/{node_id}/resource-ownership` (SEAM-26
    /// §3.26); `None` until attached, and the route answers 503, never an empty list.
    pub(crate) ownership: Option<Arc<nv_stx_platform::ownership::RegistryGuard>>,
    /// The admitted preset's ID and `budget.platform_baseline`, taken once at start, behind
    /// `GET /v1/system/nodes/{node_id}/platform-baseline` (SEAM-26 §3.10, §3.26; S1.6 task 5); `None` until attached or
    /// when the preset has no baseline, and the route answers 503, never an empty 200.
    pub(crate) platform_baseline:
        Option<nv_stx_mgmt_api::platform_baseline::AdmittedPresetBaseline>,
    /// node.toml's label and `[topology]` tags behind `GET /v1/system/nodes/{node_id}/topology` (SEAM-11 §3.6); `None`
    /// until attached, and the route answers 503, never invented tags.
    pub(crate) topology: Option<NodeTopologySource>,
    /// node.toml's `[resources]` with its defaults applied, the preset and budgets this agent applies, behind
    /// `GET /v1/system/nodes/{node_id}/resource-policy` (SEAM-19 §3.10); `None` until attached, and the route answers
    /// 503, never invented values.
    pub(crate) resource_policy: Option<nv_stx_config::bootstrap::Resources>,
    /// The startup facts behind `GET /v1/system/nodes/{node_id}/inventory` (owner ruling G2-R3): the one probe
    /// snapshot plus its MemTotal and interface-name probes and the journal head, taken once at startup and held;
    /// nothing is probed at request time (SEAM-11 INV-TOP-43). `None` until attached, and the route answers 503.
    pub(crate) inventory: Option<super::inventory::InventoryFacts>,
    /// The CP-023 provider process's state behind the services list and health (S1.18 slice 1): `not_installed` until
    /// a supervisor is attached.
    pub(crate) provider: super::providers::ProviderStatus,
    /// The state of the agent's management session with the CP-020 provider process, behind its services-list entry
    /// and health component only (WP-D3-21 slice 3): `not_installed` until a supervisor is attached. It feeds no
    /// discovery fact.
    pub(crate) cp020: super::providers::ProviderStatus,
    /// The CP-006 provider process's `nvpv/1` session state (S4.22 S2a), behind its services-list entry, its health
    /// component and the observability view's `provider` member: `not_installed` until a supervisor is attached. It
    /// feeds no discovery fact.
    pub(crate) cp006: super::providers::ProviderStatus,
    /// The CP-006 provider's last export report (S4.22 S2b-2), left by its supervisor and read only by
    /// `GET /v1/system/observability/config`: empty until a supervisor with an export context attaches one.
    pub(crate) cp006_export: super::observability_store::ExportStatus,
    /// The read-only DTS adapter's `nvpv/1` session state (S4.28 slice 1), behind node `/capabilities`
    /// `integrations[]` only: `not_installed` until a supervisor is attached.
    pub(crate) nvi06: super::providers::ProviderStatus,
    /// The DTS adapter's last report and session start, left by its supervisor and read only by node `/capabilities`
    /// (SEAM-26 §3.12: reading status never calls the adapter or DTS).
    pub(crate) nvi06_ctx: Arc<super::providers::IntegrationContext>,
    /// The read-only BMC inventory adapter's `nvpv/1` session state (S4.28 R2), behind node `/capabilities`
    /// `integrations[]` only: `not_installed` until a supervisor is attached.
    pub(crate) nvi11: super::providers::ProviderStatus,
    /// The BMC adapter's last report (with its inventory summary) and session start, left by its supervisor and
    /// read only by node `/capabilities` (reading never calls the adapter or the BMC).
    pub(crate) nvi11_ctx: Arc<super::providers::IntegrationContext>,
    /// S4.22 S4: the host's R2 audit delivery, whose per-sink cursors `GET /v1/system/observability/config` reports;
    /// `None` until attached (no `r2` member is shown then).
    pub(crate) audit_export: Option<Arc<super::audit_export::AuditExportHost>>,
    /// The development-mode state machine behind `GET /local/v1/development`; `None` when it could not be opened.
    pub(crate) devmode: Option<Arc<crate::devmode::DevMode>>,
    /// The console-binding store behind `POST /v1/system/console-bindings`; `None` when it could not be opened.
    pub(crate) console: Option<Arc<super::console::ConsoleHost>>,
    /// WP-D1-04 task 3 (M3): the agent's data-stack state, the one the console channel's HELLO reports, so
    /// `GET /v1/readiness` `data` gives the same verdict; none (unwired) keeps the empty-host answer.
    pub(crate) data_stack: Option<Arc<super::data_stack::DataStack>>,
    /// The CP-019 broker client behind `POST /v1/search` (SEAM-03 OD-MD-09, `storage.broker.local`); `None` until
    /// attached, and the route answers 503.
    pub(crate) broker: Option<Arc<dyn super::search::BrokerClient>>,
    /// The KMS relay behind `POST /v1/system/kms/admin-requests` (SEAM-17 §3.21.3); `None` off a KMS card, where the
    /// route is absent.
    pub(crate) kms_relay: Option<Arc<super::kms_relay::KmsRelay>>,
    /// The KMS end behind `POST /v1/system/kms/unseal-shares` (WP-D3-14 task 5); `None` off a KMS card, where the route
    /// is absent.
    pub(crate) kms_unseal: Option<Arc<dyn super::kms_unseal::KmsUnseal>>,
    /// The cluster bearer check of `agent.mgmt.cluster` (S1.18); `None` until attached, and every request there is
    /// refused 503 `AUZ_DEPENDENCY_UNAVAILABLE` before anything is read.
    pub(crate) cluster_verifier: Option<Arc<super::cluster_session::ClusterVerifier>>,
    /// The ProductDispatch routes of a verified cluster session (KMS 2e (ii-a2)): CP-023's session and storage's SCC;
    /// `None` until attached, and those routes answer 503 `EXT_PROVIDER_UNAVAILABLE`.
    pub(crate) cluster_dispatch: Option<Arc<super::cluster_dispatch::ClusterDispatch>>,
    /// The racks routes of a verified cluster session (S4.21): CP-020's management session and storage's SCC; `None`
    /// until attached, and those routes answer 503 `EXT_PROVIDER_UNAVAILABLE` after their authorization.
    pub(crate) racks_dispatch: Option<Arc<super::racks_dispatch::RacksDispatch>>,
    /// The cluster key routes (S4.14): CP-023's management session and storage's SCC; `None` until attached, and those
    /// routes answer 503 `EXT_PROVIDER_UNAVAILABLE`.
    pub(crate) keys_dispatch: Option<Arc<super::keys_dispatch::KeysDispatch>>,
    /// S4.13 slice 1: storage's held accelerator capability answer behind `GET /v1/system/nodes/{node_id}/accelerators`
    /// (the storage SCC); `None` until attached, and that route answers 503.
    pub(crate) accelerators: Option<Arc<dyn super::accelerators::StorageCapability>>,
    /// The storage role's SCC behind node `GET /v1/system/nodes/{node_id}/storage-discoveries` (S1.6 task 5): the
    /// agent's one storage SCC handle; `None` until attached, and the route answers 503 `ERR_DEPENDENCY_UNAVAILABLE`.
    pub(crate) storage_scc: Option<Arc<dyn super::cluster_session::StorageScc>>,
    /// The device attestation loop (WP-D3-17 L1), behind readiness's `device_attestation_*` reasons; `None` when
    /// `node.toml` has no `[identity]`.
    pub(crate) attester: Option<Arc<crate::attest::Attester>>,
    /// The hosted roles' service decisions (WP-D3-17 L2a), behind readiness's `service_admission_*` reasons; `None`
    /// without a usable `[identity]`.
    pub(crate) service_decisions: Option<Arc<crate::attest::service::ServiceDecisions>>,
    /// The node realm's provider-mechanism login broker behind `POST /v1/auth/challenges` (WP-D3-07 slice 4b); `None`
    /// when node.toml does not host `authn-reference`, and the routes then offer no mechanism.
    pub(crate) authn: Option<Arc<super::authn::AuthnBroker>>,
    /// The agent's log directory ([`crate::log_sink`]) behind `GET /v1/system/logs`; `None` until attached, and the
    /// route answers 503, never an empty list.
    pub(crate) log_dir: Option<std::path::PathBuf>,
    /// The agent's clock observations behind readiness `management.clock` (R40); `None` until attached, and the member
    /// is omitted.
    pub(crate) clock: Option<Arc<super::clock_watch::ClockWatch>>,
    /// The open `GET /v1/events` streams and their clocks (SEAM-17 owner rulings G1-R7, G1-R8).
    pub(crate) event_streams: super::events::EventStreams,
    /// The monotonic origin of the session clock.
    origin: Instant,
    /// The wall clock at `origin`, in Unix milliseconds, for display only (no trusted time, SEAM-06).
    wall_origin_ms: u64,
    /// The local-only refusals' fold (SEAM-18 §3.7, [`super::claim_audit::RefusalFold`]), one per route.
    refusals: Mutex<super::claim_audit::RefusalFold>,
    info_refusals: Mutex<super::claim_audit::RefusalFold>,
    recovery_refusals: Mutex<super::claim_audit::RefusalFold>,
    /// The recovery policy behind `POST|GET /local/v1/recovery/policy` (WP-D1-18 slice 1a), over the same journal.
    pub(crate) recovery: Arc<crate::recovery::policy::RecoveryHost>,
    /// The refused logins' folds, one per kind, keyed by the listener (S1.18: the authority is part of the key) and the
    /// throttle's source key (SEAM-18 §3.7).
    login_failed: Mutex<super::claim_audit::RefusalFold<LoginFoldKey>>,
    login_throttled: Mutex<super::claim_audit::RefusalFold<LoginFoldKey>>,
    /// A `complete` refused because the authentication provider was unavailable (WP-D3-07 slice 4b).
    login_unavailable: Mutex<super::claim_audit::RefusalFold<LoginFoldKey>>,
    /// The development-route attempts' fold on this socket, keyed by (uid, action) (WP-D1-04 task 6).
    dev_refusals: Mutex<super::claim_audit::RefusalFold<(u32, u32)>>,
    /// SHA-256 of the `MK` certificate's SubjectPublicKeyInfo, which `claim-info` returns; `None` until attached, and
    /// `claim-info` then answers `AUZ_DEPENDENCY_UNAVAILABLE` before renewing anything.
    mgmt_spki_sha256: Option<[u8; 32]>,
    /// The account creates' replays (S0.7 WP-M0-07 task 7, `POST /v1/system/accounts`).
    pub(crate) account_replays: super::accounts::Replays,
}

impl std::fmt::Debug for ClaimHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClaimHost")
            .field("node", &self.node)
            .finish_non_exhaustive()
    }
}

/// Why the claim host could not be built (exit 70/78 at start).
#[derive(Debug)]
pub(crate) enum HostError {
    /// The claim store refused (a damaged or unreadable journal).
    Store,
    /// The CSPRNG failed.
    Entropy,
    /// The claim could not be created.
    Create(AuthError),
}

impl std::fmt::Display for HostError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Store => f.write_str("the node realm's claim store is unavailable"),
            Self::Entropy => f.write_str("the CSPRNG failed"),
            Self::Create(e) => write!(f, "the activation claim could not be created: {e}"),
        }
    }
}

/// A fresh ID of a kind the agent issues ([mint.kinds] `nv-stx-agent`).
fn entropy() -> OsEntropy {
    OsEntropy(SystemRandom::new())
}

impl ClaimHost {
    /// Opens the node realm over `journal` and creates the activation claim when the node has neither a claim nor an
    /// administrator (SEAM-17 §3.10.3; its secret is not shown: the local claim needs none, and `claim-info` renews
    /// it). Returns the host and whether a claim was created now.
    ///
    /// # Errors
    /// [`HostError`].
    pub(crate) fn open(
        journal: Arc<Mutex<dyn crate::bootstrap_store::Journal>>,
        node: NodeId,
        wall_origin_ms: u64,
    ) -> Result<(Self, bool), HostError> {
        // SEAM-14 INV-AUZ-04: the node realm is the one the journal records, or a new one minted with the first claim
        let realm = match JournalBootstrapStore::persisted_node_realm(&journal) {
            Ok(Some(r)) => r,
            Ok(None) => RealmId::generate(&mut entropy()).map_err(|_| HostError::Entropy)?,
            Err(_) => return Err(HostError::Store),
        };
        let recovery = Arc::new(crate::recovery::policy::RecoveryHost::open(
            Arc::clone(&journal),
            node,
        ));
        // S1.6 part 3: the applied desired configuration, folded from its 0x8081 records; a damaged history leaves it
        // unopened (SEAM-17 INV-MGT-04: its routes answer 503, never generation "0")
        let desired =
            super::desired_config::DesiredConfigHost::open(Arc::clone(&journal), wall_origin_ms)
                .map_err(|e| tracing::error!(error = e, "desired config: the store did not open"))
                .ok()
                .map(Arc::new);
        let store = JournalBootstrapStore::open(journal, node, realm, wall_origin_ms)
            .map_err(|_| HostError::Store)?;
        let bootstrap = Bootstrap::new(store.clone(), realm);
        let created = match (store.claim(), store.has_node_admin()) {
            (Ok(None), Ok(false)) => {
                let id =
                    EnrollmentClaimId::generate(&mut entropy()).map_err(|_| HostError::Entropy)?;
                // the secret is dropped here, unshown: only its hash is stored (SEAM-14 INV-AUZ-42)
                drop(bootstrap.create(id).map_err(HostError::Create)?);
                true
            }
            (Ok(_), Ok(_)) => false,
            _ => return Err(HostError::Store),
        };
        // SEAM-14 OD-AUZ-05: the sessions are in memory, so they die with the process; a per-process random boot ID binds
        // them to it no less strictly than the host boot would
        let mut boot_id = [0u8; 16];
        SystemRandom::new()
            .fill(&mut boot_id)
            .map_err(|_| HostError::Entropy)?;
        let sessions = Sessions::new(
            MemSessionStore::default(),
            node,
            boot_id,
            NodeLifetimes::DEFAULT,
        );
        let node_login =
            super::session::NodeLogin::new(store.clone(), realm, PasswordPolicy::DEFAULT)
                .ok_or(HostError::Entropy)?;
        Ok((
            Self {
                bootstrap,
                store,
                sessions,
                node,
                realm,
                policy: PasswordPolicy::DEFAULT,
                node_login,
                product_login: super::session::ProductLoginSlot::default(),
                packages: None,
                footprint: None,
                metrics: None,
                ns_metrics: None,
                observability: None,
                desired,
                webhook_files: None,
                alert_clock: super::alerts::AlertClock::default(),
                ownership: None,
                platform_baseline: None,
                topology: None,
                resource_policy: None,
                inventory: None,
                provider: super::providers::ProviderStatus::not_installed(),
                cp020: super::providers::ProviderStatus::not_installed(),
                cp006: super::providers::ProviderStatus::not_installed(),
                cp006_export: super::observability_store::ExportStatus::default(),
                nvi06: super::providers::ProviderStatus::not_installed(),
                nvi06_ctx: Arc::default(),
                nvi11: super::providers::ProviderStatus::not_installed(),
                nvi11_ctx: Arc::default(),
                audit_export: None,
                devmode: None,
                console: None,
                data_stack: None,
                broker: None,
                kms_relay: None,
                kms_unseal: None,
                cluster_verifier: None,
                cluster_dispatch: None,
                racks_dispatch: None,
                keys_dispatch: None,
                accelerators: None,
                storage_scc: None,
                attester: None,
                service_decisions: None,
                authn: None,
                log_dir: None,
                clock: None,
                event_streams: super::events::EventStreams::new(
                    super::events::StreamTiming::PRODUCTION,
                ),
                origin: Instant::now(),
                wall_origin_ms,
                refusals: Mutex::new(super::claim_audit::RefusalFold::default()),
                info_refusals: Mutex::new(super::claim_audit::RefusalFold::default()),
                recovery_refusals: Mutex::new(super::claim_audit::RefusalFold::default()),
                recovery,
                login_failed: Mutex::new(super::claim_audit::RefusalFold::default()),
                login_throttled: Mutex::new(super::claim_audit::RefusalFold::default()),
                login_unavailable: Mutex::new(super::claim_audit::RefusalFold::default()),
                dev_refusals: Mutex::new(super::claim_audit::RefusalFold::default()),
                mgmt_spki_sha256: None,
                account_replays: super::accounts::Replays::new().ok_or(HostError::Entropy)?,
            },
            created,
        ))
    }

    /// The host with the `MK` SPKI SHA-256 that `claim-info` returns (SEAM-17 §3.10.5).
    pub(crate) fn with_mgmt_spki_sha256(mut self, spki_sha256: Option<[u8; 32]>) -> Self {
        self.mgmt_spki_sha256 = spki_sha256;
        self
    }

    fn fold(
        &self,
        route: super::claim_audit::LocalRoute,
    ) -> &Mutex<super::claim_audit::RefusalFold> {
        match route {
            super::claim_audit::LocalRoute::Claim => &self.refusals,
            super::claim_audit::LocalRoute::ClaimInfo => &self.info_refusals,
            super::claim_audit::LocalRoute::RecoveryPolicy => &self.recovery_refusals,
        }
    }

    /// The host with its packages store (S1.7 PR-1).
    pub(crate) fn with_packages(
        mut self,
        packages: Option<Arc<super::package::PackageHost>>,
    ) -> Self {
        self.packages = packages;
        self
    }

    /// The host with its console-binding store (MASTER_PLAN §9.4.19 task 1).
    pub(crate) fn with_console(
        mut self,
        console: Option<Arc<super::console::ConsoleHost>>,
    ) -> Self {
        self.console = console;
        self
    }

    /// The host with the agent's data-stack state (WP-D1-04 task 3, M3), shared with its console channel.
    pub(crate) fn with_data_stack(
        mut self,
        data_stack: Option<Arc<super::data_stack::DataStack>>,
    ) -> Self {
        self.data_stack = data_stack;
        self
    }

    /// The host with its footprint report (EX-D0-11).
    pub(crate) fn with_footprint(
        mut self,
        footprint: Option<Arc<crate::footprint::FootprintHost>>,
    ) -> Self {
        self.footprint = footprint;
        self
    }

    /// The host with its system-scope metric source (S4.22 step 2).
    pub(crate) fn with_metrics(
        mut self,
        metrics: Option<Arc<dyn super::metrics_read::SystemMetricSource>>,
    ) -> Self {
        self.metrics = metrics;
        self
    }

    /// The host with the lb's namespace metric store (S4.22 task 2 slice 1b).
    pub(crate) fn with_ns_metrics(
        mut self,
        ns_metrics: Option<Arc<super::ns_metrics::NamespaceMetricStore>>,
    ) -> Self {
        self.ns_metrics = ns_metrics;
        self
    }

    /// The host with its stored export-sink configuration (S4.22 S1).
    pub(crate) fn with_observability(
        mut self,
        observability: Option<Arc<super::observability_store::ObservabilityHost>>,
    ) -> Self {
        self.observability = observability;
        self
    }

    /// The host with its platform resource-ownership registry (SEAM-26 §3.26; the guard the helper is checked against).
    pub(crate) fn with_ownership(
        mut self,
        ownership: Option<Arc<nv_stx_platform::ownership::RegistryGuard>>,
    ) -> Self {
        self.ownership = ownership;
        self
    }

    /// The host with the admitted preset's platform baseline (SEAM-26 §3.10; S1.6 task 5), taken once at start.
    pub(crate) fn with_platform_baseline(
        mut self,
        baseline: Option<nv_stx_mgmt_api::platform_baseline::AdmittedPresetBaseline>,
    ) -> Self {
        self.platform_baseline = baseline;
        self
    }

    /// The host with node.toml's label and `[topology]` tags and the build's deployment profile (SEAM-11 §3.6).
    pub(crate) fn with_topology(mut self, topology: Option<NodeTopologySource>) -> Self {
        self.topology = topology;
        self
    }

    /// The host with node.toml's effective `[resources]` (SEAM-19 §3.10): the preset and the two budgets after the
    /// parser's defaults.
    pub(crate) fn with_resource_policy(
        mut self,
        resources: Option<nv_stx_config::bootstrap::Resources>,
    ) -> Self {
        self.resource_policy = resources;
        self
    }

    /// The host with the startup inventory facts behind `GET /v1/system/nodes/{node_id}/inventory` (owner ruling
    /// G2-R3).
    pub(crate) fn with_inventory(
        mut self,
        facts: Option<super::inventory::InventoryFacts>,
    ) -> Self {
        self.inventory = facts;
        self
    }

    /// The host serving the agent's log directory at `GET /v1/system/logs` (SEAM-17 owner ruling G1-R3).
    pub(crate) fn with_log_dir(mut self, dir: Option<std::path::PathBuf>) -> Self {
        self.log_dir = dir;
        self
    }

    /// The host reporting `clock`'s observations as readiness `management.clock` (R40).
    pub(crate) fn with_clock(mut self, clock: Option<Arc<super::clock_watch::ClockWatch>>) -> Self {
        self.clock = clock;
        self
    }

    /// The host with `GET /v1/events` streams on other clocks (a test shortens them).
    #[cfg(test)]
    pub(crate) fn with_event_timing(mut self, timing: super::events::StreamTiming) -> Self {
        self.event_streams = super::events::EventStreams::new(timing);
        self
    }

    /// The host reporting the CP-023 supervisor's state (S1.18 slice 1).
    pub(crate) fn with_provider(mut self, provider: super::providers::ProviderStatus) -> Self {
        self.provider = provider;
        self
    }

    /// The host reporting the CP-020 management-session supervisor's state (WP-D3-21 slice 3).
    pub(crate) fn with_cp020_provider(mut self, cp020: super::providers::ProviderStatus) -> Self {
        self.cp020 = cp020;
        self
    }

    /// The host reporting the CP-006 provider supervisor's state (S4.22 S2a).
    pub(crate) fn with_cp006_provider(mut self, cp006: super::providers::ProviderStatus) -> Self {
        self.cp006 = cp006;
        self
    }

    /// The host reading the CP-006 provider's export report from `status`, the one its supervisor writes (S4.22 S2b-2).
    pub(crate) fn with_cp006_export(
        mut self,
        status: super::observability_store::ExportStatus,
    ) -> Self {
        self.cp006_export = status;
        self
    }

    /// The host reporting the DTS adapter's supervisor state and the report context its session fills (S4.28 slice 1).
    pub(crate) fn with_nvi06(
        mut self,
        status: super::providers::ProviderStatus,
        ctx: Arc<super::providers::IntegrationContext>,
    ) -> Self {
        self.nvi06 = status;
        self.nvi06_ctx = ctx;
        self
    }

    /// The host reporting the BMC adapter's supervisor state and the report context its session fills (S4.28 R2).
    pub(crate) fn with_nvi11(
        mut self,
        status: super::providers::ProviderStatus,
        ctx: Arc<super::providers::IntegrationContext>,
    ) -> Self {
        self.nvi11 = status;
        self.nvi11_ctx = ctx;
        self
    }

    /// The host reporting the R2 cursors of `audit` (S4.22 S4), the one the CP-006 session serves.
    pub(crate) fn with_audit_export(
        mut self,
        audit: Option<Arc<super::audit_export::AuditExportHost>>,
    ) -> Self {
        self.audit_export = audit;
        self
    }

    /// The node-administration rule of the upload and footprint routes: the claim's restricted host-maintenance
    /// session is refused, and only an active account holding `node.admin` passes (SEAM-14 INV-AUZ-13).
    ///
    /// # Errors
    /// `AUZ_DENIED`, or `AUZ_DEPENDENCY_UNAVAILABLE` when the account store cannot be read.
    pub(crate) fn require_node_admin(&self, session: &VerifiedSession) -> Result<(), Refusal> {
        self.require_any_role(session, &[NODE_ADMIN_ROLE])
    }

    /// The registry's role gate (S0.7 WP-M0-07 task 7; SEAM-14 INV-AUZ-13): the claim's restricted host-maintenance
    /// session is refused, and only an active account holding at least one of `roles` passes. An empty `roles` passes
    /// no one: a row that needs no role never calls this.
    ///
    /// # Errors
    /// `AUZ_DENIED`, or `AUZ_DEPENDENCY_UNAVAILABLE` when the account store cannot be read.
    pub(crate) fn require_any_role(
        &self,
        session: &VerifiedSession,
        roles: &[&str],
    ) -> Result<(), Refusal> {
        if session.restriction == Restriction::HostMaintenance {
            return Err(Refusal::problem(auz::AUZ_DENIED));
        }
        match self.store.active_account_of(session.principal_id) {
            Ok(Some((_, _, held))) if held.iter().any(|r| roles.contains(&r.as_str())) => Ok(()),
            Ok(_) => Err(Refusal::problem(auz::AUZ_DENIED)),
            Err(_) => Err(Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE)),
        }
    }

    /// The password policy new verifiers are made under (the claim consume's and an account create's).
    pub(crate) fn password_policy(&self) -> &PasswordPolicy {
        &self.policy
    }

    /// The host with its CP-019 broker client (S4.2 c, `POST /v1/search`).
    pub(crate) fn with_broker(
        mut self,
        broker: Option<Arc<dyn super::search::BrokerClient>>,
    ) -> Self {
        self.broker = broker;
        self
    }

    /// The KMS relay (SEAM-17 §3.21.3): `Some` only on a KMS card.
    pub(crate) fn with_kms_relay(mut self, relay: Option<Arc<super::kms_relay::KmsRelay>>) -> Self {
        self.kms_relay = relay;
        self
    }

    /// The KMS end of the officer unseal-share route (WP-D3-14 task 5): `Some` only on a KMS card.
    pub(crate) fn with_kms_unseal(
        mut self,
        end: Option<Arc<dyn super::kms_unseal::KmsUnseal>>,
    ) -> Self {
        self.kms_unseal = end;
        self
    }

    /// The cluster bearer check of `agent.mgmt.cluster` (S1.18).
    pub(crate) fn with_cluster_verifier(
        mut self,
        verifier: Option<Arc<super::cluster_session::ClusterVerifier>>,
    ) -> Self {
        self.cluster_verifier = verifier;
        self
    }

    /// The product realm's login of `agent.mgmt.cluster` (S1.18 issuer: [`super::cluster_login::ProductLogin`]),
    /// attached at once (tests; production fills the slot late, [`Self::with_product_login_slot`]).
    #[cfg(test)]
    pub(crate) fn with_product_login(
        mut self,
        login: Option<Arc<dyn super::session::LocalLogin>>,
    ) -> Self {
        self.product_login = super::session::ProductLoginSlot::attached(login);
        self
    }

    /// The product realm's login slot, filled late by the start-time realm confirm (S1.18 wiring,
    /// [`super::realm_confirm::start`]).
    pub(crate) fn with_product_login_slot(
        mut self,
        slot: super::session::ProductLoginSlot,
    ) -> Self {
        self.product_login = slot;
        self
    }

    /// The dispatch of `agent.mgmt.cluster`'s ProductDispatch routes (KMS 2e (ii-a2)).
    pub(crate) fn with_cluster_dispatch(
        mut self,
        dispatch: Option<Arc<super::cluster_dispatch::ClusterDispatch>>,
    ) -> Self {
        self.cluster_dispatch = dispatch;
        self
    }

    /// The dispatch of `agent.mgmt.cluster`'s racks routes (S4.21).
    pub(crate) fn with_racks_dispatch(
        mut self,
        dispatch: Option<Arc<super::racks_dispatch::RacksDispatch>>,
    ) -> Self {
        self.racks_dispatch = dispatch;
        self
    }

    /// The dispatch of `agent.mgmt.cluster`'s key routes (S4.14).
    pub(crate) fn with_keys_dispatch(
        mut self,
        dispatch: Option<Arc<super::keys_dispatch::KeysDispatch>>,
    ) -> Self {
        self.keys_dispatch = dispatch;
        self
    }

    /// Storage's accelerator capability answer over the SCC (S4.13 slice 1).
    pub(crate) fn with_accelerators(
        mut self,
        source: Option<Arc<dyn super::accelerators::StorageCapability>>,
    ) -> Self {
        self.accelerators = source;
        self
    }

    /// The storage role's SCC behind node `/storage-discoveries` (S1.6 task 5).
    pub(crate) fn with_storage_scc(
        mut self,
        scc: Option<Arc<dyn super::cluster_session::StorageScc>>,
    ) -> Self {
        self.storage_scc = scc;
        self
    }

    /// The device attestation loop (WP-D3-17 L1): `Some` when `node.toml` has an `[identity]` table.
    pub(crate) fn with_attester(mut self, attester: Option<Arc<crate::attest::Attester>>) -> Self {
        self.attester = attester;
        self
    }

    /// The hosted roles' service decisions (WP-D3-17 L2a).
    pub(crate) fn with_service_decisions(
        mut self,
        d: Option<Arc<crate::attest::service::ServiceDecisions>>,
    ) -> Self {
        self.service_decisions = d;
        self
    }

    /// The host with its provider-mechanism login broker (WP-D3-07 slice 4b).
    pub(crate) fn with_authn(mut self, authn: Option<Arc<super::authn::AuthnBroker>>) -> Self {
        self.authn = authn;
        self
    }

    /// The host with its webhook-file deliveries (CP-001 / S4.23 T2 (b) P1).
    pub(crate) fn with_webhook_files(
        mut self,
        files: Option<Arc<super::webhook_files::WebhookFiles>>,
    ) -> Self {
        self.webhook_files = files;
        self
    }

    /// The host with its development-mode state machine (S1.8 task 2).
    pub(crate) fn with_devmode(mut self, devmode: Option<Arc<crate::devmode::DevMode>>) -> Self {
        self.devmode = devmode;
        self
    }

    /// Milliseconds on the session clock (monotonic from start).
    pub(crate) fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Folds a local-only refusal of `uid` on `route` and writes its J1 record when it opens a window (SEAM-18 §3.7).
    /// Called after the answer was written, so the refusal's answer never waits on the journal.
    pub(crate) fn refused(&self, uid: u32, route: super::claim_audit::LocalRoute) {
        let now = self.now_ms();
        let fold = self.fold(route);
        let Some(suppressed) = fold.lock().ok().and_then(|mut f| f.note(uid, now)) else {
            return;
        };
        if let Err(e) = self
            .store
            .append_audit(super::claim_audit::ClaimEvent::Refused {
                uid,
                suppressed,
                route,
            })
        {
            // its count is carried into the uid's next record, never dropped uncounted
            if let Ok(mut f) = fold.lock() {
                f.unwritten(&uid, suppressed);
            }
            tracing::warn!(
                f.uid = uid,
                f.suppressed = suppressed,
                error = ?e,
                "local-only refusal: the J1 audit record was not written; its count moves to the next record"
            );
        }
    }

    /// Folds `peer`'s attempt at development route `action` (5 enable, 6 disable) on this socket and, when it opens the
    /// (uid, action) window, writes its `dev.mode.refused` record through [`crate::devmode::DevMode::refuse_peer`], the
    /// record `agent.admin.local` writes for a refused peer (WP-D1-04 task 6). Called after the answer was written, so
    /// the answer and its timing equal an unknown route's. A host without the state machine writes nothing (logged); a
    /// record that is not written is logged by `refuse_peer`. Blocking: at most one `fdatasync`.
    pub(crate) fn development_refused(&self, peer: crate::devmode::Peer, action: u32) {
        let Some(dev) = self.devmode.as_ref() else {
            tracing::warn!(
                f.uid = peer.uid,
                f.action = action,
                "agent.mgmt.local: a development route was refused without a development state machine; no record"
            );
            return;
        };
        let now = self.now_ms();
        // a poisoned fold still writes: an unbounded record beats a missing one
        let opens = match self.dev_refusals.lock() {
            Ok(mut f) => f.note((peer.uid, action), now).is_some(),
            Err(_) => true,
        };
        if opens {
            dev.refuse_peer(peer, action);
        }
    }

    /// Writes the J1 record of session `session_id` of `principal` reaching `e` ([`super::session_audit`]), through the
    /// journal's audit-only door. Blocking: one `fdatasync`.
    ///
    /// # Errors
    /// `Unavailable` when the record cannot be built; the store's persistence error.
    pub(crate) fn audit_session(
        &self,
        principal: &PrincipalId,
        session_id: &CredentialId,
        e: super::session_audit::SessionEvent,
    ) -> Result<(), StoreError> {
        let at = self.store.now_unix_ns().ok_or(StoreError::Unavailable)?;
        let (_, _, bytes) = super::session_audit::record(
            *self.node.as_bytes(),
            at,
            *principal.as_bytes(),
            *session_id.as_bytes(),
            e,
        )
        .map_err(|_| StoreError::Unavailable)?;
        self.store.append_audit_bytes(&bytes)
    }

    /// Writes the refusal fold's outstanding counts at a clean stop (SEAM-18 §3.7): one `mgt.local_only.refused`
    /// record per key with refusals folded since its last record, which can be that key's second record in its window.
    /// Returns the records written; a record that is not written is logged (the stop goes on).
    pub(crate) fn flush_refusals(&self) -> usize {
        let mut written = 0usize;
        for route in [
            super::claim_audit::LocalRoute::Claim,
            super::claim_audit::LocalRoute::ClaimInfo,
            super::claim_audit::LocalRoute::RecoveryPolicy,
        ] {
            let held = self
                .fold(route)
                .lock()
                .map(|mut f| f.drain())
                .unwrap_or_default();
            for (uid, suppressed) in held {
                match self
                    .store
                    .append_audit(super::claim_audit::ClaimEvent::Refused {
                        uid,
                        suppressed,
                        route,
                    }) {
                    Ok(()) => written = written.saturating_add(1),
                    Err(e) => tracing::warn!(
                        f.uid = uid,
                        f.suppressed = suppressed,
                        error = ?e,
                        "local-only refusals at stop: the J1 audit record was not written"
                    ),
                }
            }
        }
        for r in [
            super::session_audit::LoginRefusal::Failed,
            super::session_audit::LoginRefusal::Throttled,
            super::session_audit::LoginRefusal::ProviderUnavailable,
        ] {
            let held = self
                .login_fold(r)
                .lock()
                .map(|mut f| f.drain())
                .unwrap_or_default();
            for ((listener, source), suppressed) in held {
                match self.write_login_refused(r, listener, &source, suppressed) {
                    Ok(()) => written = written.saturating_add(1),
                    Err(e) => tracing::warn!(
                        f.refusal = ?r,
                        f.suppressed = suppressed,
                        error = ?e,
                        "refused logins at stop: the J1 audit record was not written"
                    ),
                }
            }
        }
        // agent.recovery.local's refused logins (WP-D1-18 slice 1b), folded per uid
        written.saturating_add(crate::recovery::login::flush(self))
    }

    fn login_fold(
        &self,
        r: super::session_audit::LoginRefusal,
    ) -> &Mutex<super::claim_audit::RefusalFold<LoginFoldKey>> {
        match r {
            super::session_audit::LoginRefusal::Failed => &self.login_failed,
            super::session_audit::LoginRefusal::Throttled => &self.login_throttled,
            super::session_audit::LoginRefusal::ProviderUnavailable => &self.login_unavailable,
        }
    }

    /// Writes one refused-login record `r` of `source` on `listener` carrying `suppressed`, through the audit-only door.
    fn write_login_refused(
        &self,
        r: super::session_audit::LoginRefusal,
        listener: super::session_audit::LoginListener,
        source: &[u8],
        suppressed: u32,
    ) -> Result<(), StoreError> {
        let at = self.store.now_unix_ns().ok_or(StoreError::Unavailable)?;
        let (_, _, bytes) = super::session_audit::refused_record(
            *self.node.as_bytes(),
            at,
            r,
            listener,
            source,
            suppressed,
        )
        .map_err(|_| StoreError::Unavailable)?;
        self.store.append_audit_bytes(&bytes)
    }

    /// Folds a refused login from `source` on `listener` and writes its J1 record when it opens the (listener,
    /// source) window (SEAM-18 §3.7): at most one record per listener, source and kind per window, and `FOLD_KEYS + 1`
    /// per kind, so a guesser buys at most one `fdatasync` per source per window. Called after the answer was written,
    /// so a refused login's answer and timing never wait on the journal. Blocking: at most one `fdatasync`.
    pub(crate) fn login_refused(
        &self,
        r: super::session_audit::LoginRefusal,
        listener: super::session_audit::LoginListener,
        source: &[u8],
    ) {
        let now = self.now_ms();
        let fold = self.login_fold(r);
        let key: LoginFoldKey = (listener, source.to_vec());
        let Some(suppressed) = fold.lock().ok().and_then(|mut f| f.note(key.clone(), now)) else {
            return;
        };
        if let Err(e) = self.write_login_refused(r, listener, source, suppressed) {
            // its count is carried into the source's next record, never dropped uncounted
            if let Ok(mut f) = fold.lock() {
                f.unwritten(&key, suppressed);
            }
            tracing::warn!(
                f.refusal = ?r,
                f.suppressed = suppressed,
                error = ?e,
                "refused login: the J1 audit record was not written; its count is carried forward"
            );
        }
    }

    /// Renews the claim secret (SEAM-17 §3.10.5 `claim-info`): the batch writes the claim at the next
    /// `secret_generation` with its J1 `mgt.claim.renewed` record, and the new secret is returned once. It is never
    /// logged; only its hash is stored (SEAM-14 INV-AUZ-42).
    fn renew(&self, rq: &RequestId) -> Result<ClaimInfoResponse, Refusal> {
        // checked before anything is renewed, so a host without it never burns a secret it cannot pair with its pin
        let spki = self
            .mgmt_spki_sha256
            .ok_or(Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE))?;
        // Per SEAM-14 §3.19 S4-1, the proof is LocalRoot, which only the uid-0 path of `respond` reaches
        let (issued, event) =
            super::claim_audit::in_request(rq, || self.bootstrap.renew(ClaimProof::LocalRoot))
                .map_err(|e| match e {
                    AuthError::BootstrapClosed => Refusal::problem(auz::AUZ_BOOTSTRAP_CLOSED),
                    // SEAM-20 INV-ERR-13: the renewal batch carries its mgt.claim.renewed record with `rq` (built under
                    // `in_request` above), so that record's presence is the batch's durability: reconcile by request
                    AuthError::OutcomeUnknown => Refusal::outcome_unknown(request_reconcile(rq)),
                    _ => Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE),
                })?;
        let BootstrapEvent::ClaimRenewed {
            claim_id,
            secret_generation,
        } = event
        else {
            return Err(Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE));
        };
        // its J1 mgt.claim.renewed record was committed in the renewal's batch; IDs only, never the secret
        tracing::info!(
            f.claim_id = %claim_id.to_text(),
            f.secret_generation = secret_generation,
            "node claim secret renewed on agent.mgmt.local (every earlier secret stops verifying)"
        );
        Ok(ClaimInfoResponse {
            claim_id: issued.claim_id().to_text(),
            secret: Secret::new(issued.text()),
            secret_generation: secret_generation.to_string(),
            spki_sha256: spki.iter().map(|b| format!("{b:02x}")).collect(),
        })
    }

    /// The display wall time of session-clock instant `mono_ms` (no trusted time, SEAM-06).
    pub(crate) fn wall(&self, mono_ms: u64) -> Result<Rfc3339Millis, ()> {
        Rfc3339Millis::from_unix_millis(self.wall_unix_ms(mono_ms)).ok_or(())
    }

    /// The display wall time of session-clock instant `mono_ms`, Unix milliseconds (no trusted time, SEAM-06).
    pub(crate) fn wall_unix_ms(&self, mono_ms: u64) -> u64 {
        self.wall_origin_ms.saturating_add(mono_ms)
    }

    /// Consumes the claim for `admin` (SEAM-17 §3.10.5) and issues the restricted session. The hash runs here, on the
    /// caller's blocking thread.
    fn consume(
        &self,
        admin: &LoginName,
        password: &SecretBytes,
        rq: &RequestId,
    ) -> Result<ClaimResponse, Refusal> {
        let claim_id = match self.store.claim() {
            Ok(Some(c)) => c.claim_id,
            // SEAM-14 INV-AUZ-41: no claim is the one closed answer
            Ok(None) => return Err(Refusal::problem(auz::AUZ_BOOTSTRAP_CLOSED)),
            Err(_) => return Err(Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE)),
        };
        let mut e = entropy();
        let (Ok(principal), Ok(credential)) = (
            PrincipalId::generate(&mut e),
            CredentialId::generate(&mut e),
        ) else {
            return Err(Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE));
        };
        // Per SEAM-14 §3.19 S4-1, the proof is LocalRoot, which only the uid-0 path of `respond` reaches
        let (first, event) = super::claim_audit::in_request(rq, || {
            self.bootstrap.consume(
                claim_id,
                ClaimProof::LocalRoot,
                admin,
                password,
                principal,
                credential,
                &self.policy,
            )
        })
        .map_err(|e| match e {
            AuthError::BootstrapClosed => Refusal::problem(auz::AUZ_BOOTSTRAP_CLOSED),
            // SEAM-20 INV-ERR-13: the consume batch carries its mgt.session.bootstrap_consumed record with `rq`
            // (built under `in_request` above), so that record's presence is the batch's durability
            AuthError::OutcomeUnknown => Refusal::outcome_unknown(request_reconcile(rq)),
            AuthError::InvalidInput => Refusal::field("admin"),
            _ => Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE),
        })?;
        if let BootstrapEvent::ClaimConsumed {
            claim_id,
            principal_id,
            ..
        } = &event
        {
            // its J1 mgt.session.bootstrap_consumed record was committed in the consume batch
            tracing::info!(
                f.claim_id = %claim_id.to_text(),
                f.principal_id = %principal_id.to_text(),
                "node claim consumed on agent.mgmt.local (first node administrator created)"
            );
        }
        let account_id = first.record.principal_id.to_text();
        // nv-stx7's P5: a session failure after the durable consume is still 201, with session null; so is a session
        // whose J1 mgt.session.created record is not written (management audit before acknowledgement): it is revoked
        let session = self
            .issue(&first.record.principal_id, admin)
            .ok()
            .and_then(|s| self.audited_claim_session(&first.record.principal_id, s));
        let warnings = if session.is_none() {
            vec![WarningView {
                code: WARNING_LOGIN_REQUIRED.to_owned(),
                text: "the administrator was created; log in with its password".to_owned(),
            }]
        } else {
            Vec::new()
        };
        Ok(ClaimResponse {
            account_id,
            session,
            warnings,
        })
    }

    /// `s` once its J1 `mgt.session.created` record (action 2) is durable; otherwise `s` is revoked and `None`.
    fn audited_claim_session(
        &self,
        principal: &PrincipalId,
        s: LoginResponse,
    ) -> Option<LoginResponse> {
        let sid = CredentialId::parse_text(&s.session.session_id).ok()?;
        match self.audit_session(
            principal,
            &sid,
            super::session_audit::SessionEvent::ClaimCreated,
        ) {
            Ok(()) => Some(s),
            Err(e) => {
                let _ = self.sessions.revoke(sid, RevokeReason::Administrative);
                tracing::warn!(
                    f.session_id = %s.session.session_id,
                    error = ?e,
                    "node claim: the restricted session's audit record was not written; the session is revoked"
                );
                None
            }
        }
    }

    fn issue(&self, principal: &PrincipalId, admin: &LoginName) -> Result<LoginResponse, ()> {
        // Per SEAM-14 §3.7, minted at the generation the consume batch wrote (S4 gate S4-8), restricted (§3.19)
        self.issue_session(
            principal,
            admin,
            CredentialGeneration::FIRST,
            Restriction::HostMaintenance,
            Factor::LocalPeer,
        )
    }

    /// Issues a `NodeMgmt` session for `principal` at `generation` and renders it as a `LoginResponse`.
    pub(crate) fn issue_session(
        &self,
        principal: &PrincipalId,
        login: &LoginName,
        generation: CredentialGeneration,
        restriction: Restriction,
        factor: Factor,
    ) -> Result<LoginResponse, ()> {
        let sid = CredentialId::generate(&mut entropy()).map_err(|_| ())?;
        let now = self.now_ms();
        let audience = Audience::NodeMgmt(self.node);
        let assurance = Assurance::new(1, factor.bit()).map_err(|_| ())?;
        let issued = self
            .sessions
            .issue_restricted(
                sid,
                *principal,
                self.realm,
                audience,
                assurance,
                PrincipalStanding {
                    credential_generation: generation,
                    policy_generation: 0,
                },
                now,
                restriction,
            )
            .map_err(|_| ())?;
        let refresh = issued.refresh.ok_or(())?;
        let l = NodeLifetimes::DEFAULT;
        Ok(LoginResponse {
            access_token: Secret::new(issued.access.text()),
            refresh_token: Some(Secret::new(refresh.text())),
            session: self.session_view(
                sid,
                principal,
                login,
                vec![factor.name().to_owned()],
                (
                    now,
                    now.saturating_add(l.access_ms()),
                    now.saturating_add(l.absolute_ms()),
                ),
                restriction,
            )?,
        })
    }

    /// The SEAM-17 §3.10.2 view of a session; `times` are (created, access expiry, absolute expiry) on the session
    /// clock.
    pub(crate) fn session_view(
        &self,
        sid: CredentialId,
        principal: &PrincipalId,
        login: &LoginName,
        assurance: Vec<String>,
        times: (u64, u64, u64),
        restriction: Restriction,
    ) -> Result<SessionView, ()> {
        Ok(SessionView {
            session_id: sid.to_text(),
            principal: PrincipalRef {
                principal_id: principal.to_text(),
                login: login.as_str().to_owned(),
            },
            issuer: format!("nv-stx-node:{}", self.node.to_text()),
            audience: Audience::NodeMgmt(self.node).text(),
            mechanism: "local".to_owned(),
            assurance,
            created_at: self.wall(times.0)?,
            access_expires_at: self.wall(times.1)?,
            refresh_expires_at: self.wall(times.2)?,
            policy_generation: 0,
            restricted_host_maintenance: restriction == Restriction::HostMaintenance,
        })
    }
}

/// The factor a session was issued on (SEAM-14 §3.6 `FactorSet`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Factor {
    /// Bit 0, a verified local password.
    Password,
    /// Bit 3, a uid-0 peer on `agent.mgmt.local`.
    LocalPeer,
    /// Bit 1, a verified key-pair proof from an authentication provider (SEAM-14 §3.6 `FactorSet` `public_key`).
    PublicKey,
}

impl Factor {
    fn bit(self) -> u16 {
        match self {
            Self::Password => 1,
            Self::LocalPeer => FACTOR_LOCAL_PEER,
            Self::PublicKey => FACTOR_PUBLIC_KEY,
        }
    }
    /// The factor's name in `SessionView.assurance`.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::LocalPeer => "local_peer",
            Self::PublicKey => "public_key",
        }
    }
    /// The factors of a session's bits, by name.
    pub(crate) fn names(bits: u16) -> Vec<String> {
        [Self::Password, Self::PublicKey, Self::LocalPeer]
            .into_iter()
            .filter(|f| bits & f.bit() != 0)
            .map(|f| f.name().to_owned())
            .collect()
    }
}

/// A refused request: a problem, or a close with nothing rendered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// Render this code (with this status when the route's contract names another than the registry's).
    Problem {
        code: ErrorCode,
        status: Option<u16>,
        /// The refused field: a request member's name (`release.artifact_digest`), or (EX-D0-04 configure) a JSON
        /// Pointer the caller sent, built at run time by [`Refusal::pointer`] and so owned. Never a value.
        field: Option<Cow<'static, str>>,
        /// The identity to reconcile by, chosen by the call site that knows the batch; `None` for every code whose
        /// effect is not `unknown`.
        reconcile: Option<ProblemReconcile>,
    },
    /// Close the connection; render nothing.
    Close,
}

impl Refusal {
    pub(crate) fn problem(code: ErrorCode) -> Self {
        Self::Problem {
            code,
            status: None,
            field: None,
            reconcile: None,
        }
    }
    pub(crate) fn status(code: ErrorCode, status: u16) -> Self {
        Self::Problem {
            code,
            status: Some(status),
            field: None,
            reconcile: None,
        }
    }
    pub(crate) fn field(name: &'static str) -> Self {
        Self::Problem {
            code: mgt::MGT_FIELD_INVALID,
            status: None,
            field: Some(Cow::Borrowed(name)),
            reconcile: None,
        }
    }
    /// `code` naming the request's own JSON Pointer `pointer` (EX-D0-04 configure; SEAM-17 §3.8, the coordinator's
    /// terms of 24 November 2026): [`problem_pointer`]'s form of it, never a value.
    pub(crate) fn pointer(code: ErrorCode, pointer: &str) -> Self {
        Self::Problem {
            code,
            status: None,
            field: Some(Cow::Owned(problem_pointer(pointer))),
            reconcile: None,
        }
    }
    /// `ERR_OUTCOME_UNKNOWN` with the identity to reconcile by (SEAM-20 INV-ERR-13): the batch may be durable.
    pub(crate) fn outcome_unknown(reconcile: ProblemReconcile) -> Self {
        Self::Problem {
            code: err::ERR_OUTCOME_UNKNOWN,
            status: None,
            field: None,
            reconcile: Some(reconcile),
        }
    }
}

/// The `request` reconcile reference of request `rq` (SEAM-20 owner ruling, 8 November 2026). Only a call site whose
/// batch carries an audit record holding `rq` (proto field 12, built under [`super::claim_audit::in_request`]) may
/// use it.
pub(crate) fn request_reconcile(rq: &RequestId) -> ProblemReconcile {
    ProblemReconcile {
        kind: ProblemReconcileKind::Request,
        id: rq.to_text(),
    }
}

/// Binds `<runtime_dir>/agent/mgmt.sock`, mode 0660.
///
/// # Errors
/// The socket call's error; `AddrInUse` when a live socket is at the path.
pub(crate) fn bind(runtime_dir: &Path) -> io::Result<(UnixListener, PathBuf)> {
    let path = runtime_dir.join(SOCKET);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    if std::fs::symlink_metadata(&path).is_ok() {
        // Per SEAM-19 §3.9, never steal a live socket (a second agent); a stale one is replaced
        if std::os::unix::net::UnixStream::connect(&path).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "a live agent.mgmt.local socket is at the path",
            ));
        }
        std::fs::remove_file(&path)?;
    }
    let l = UnixListener::bind(&path)?;
    // Per SEAM-17 §3.10.4, 0660 (group nvstx-admin in the unit; the group is the packaging's, a residual here)
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660))?;
    Ok((l, path))
}

/// The connection cap (SEAM-17 §3.10.5).
#[derive(Debug, Default)]
pub(crate) struct Gate {
    total: usize,
    non_root: usize,
    per_uid: HashMap<u32, usize>,
}

impl Gate {
    /// Takes a slot for `uid`, or refuses.
    pub(crate) fn admit(&mut self, uid: u32) -> bool {
        if self.total >= MAX_CONNECTIONS {
            return false;
        }
        if uid != 0 {
            let mine = self.per_uid.get(&uid).copied().unwrap_or(0);
            if self.non_root >= MAX_NON_ROOT || mine >= MAX_PER_UID {
                return false;
            }
            self.per_uid.insert(uid, mine.saturating_add(1));
            self.non_root = self.non_root.saturating_add(1);
        }
        self.total = self.total.saturating_add(1);
        true
    }

    /// Returns `uid`'s slot.
    pub(crate) fn release(&mut self, uid: u32) {
        self.total = self.total.saturating_sub(1);
        if uid != 0 {
            self.non_root = self.non_root.saturating_sub(1);
            match self.per_uid.get(&uid).copied() {
                Some(n) if n > 1 => {
                    self.per_uid.insert(uid, n.saturating_sub(1));
                }
                _ => {
                    self.per_uid.remove(&uid);
                }
            }
        }
    }
}

struct Slot {
    gate: Arc<Mutex<Gate>>,
    uid: u32,
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Ok(mut g) = self.gate.lock() {
            g.release(self.uid);
        }
    }
}

/// Serves the socket until the task is dropped.
pub(crate) async fn serve(l: UnixListener, host: Arc<ClaimHost>) {
    let gate = Arc::new(Mutex::new(Gate::default()));
    loop {
        let stream = match l.accept().await {
            Ok((s, _)) => s,
            Err(e) => {
                tracing::warn!(listener = "agent.mgmt.local", error = %e, "accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        // SEAM-17 OD-MGT-13: the peer is the kernel's SO_PEERCRED of this socket, nothing the peer sends
        let Ok(cred) = stream.peer_cred() else {
            continue;
        };
        let uid = cred.uid();
        let peer = crate::devmode::Peer {
            uid,
            gid: cred.gid(),
            pid: cred.pid().and_then(|p| u32::try_from(p).ok()).unwrap_or(0),
        };
        let admitted = gate.lock().map(|mut g| g.admit(uid)).unwrap_or(false);
        if !admitted {
            // over the cap: closed at accept, nothing rendered
            continue;
        }
        let slot = Slot {
            gate: Arc::clone(&gate),
            uid,
        };
        let host = Arc::clone(&host);
        tokio::spawn(async move {
            let _slot = slot;
            let mut stream = stream;
            respond_peer(&mut stream, peer, &host).await;
        });
    }
}

/// [`respond_peer`] for a peer known by its uid alone (gid and pid 0): the tests' door.
#[cfg(test)]
pub(crate) async fn respond<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    uid: u32,
    host: &Arc<ClaimHost>,
) {
    let peer = crate::devmode::Peer {
        uid,
        gid: 0,
        pid: 0,
    };
    respond_peer(s, peer, host).await;
}

/// Answers one request from `peer` (the kernel's `SO_PEERCRED` at accept) on `s`, then closes it.
pub(crate) async fn respond_peer<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    peer: crate::devmode::Peer,
    host: &Arc<ClaimHost>,
) {
    let uid = peer.uid;
    // minted before the handler, so a batch's audit record and the answer's problem carry the one request ID; no ID
    // from the CSPRNG: closed, nothing run or rendered
    let Some(rq) = mint_request_id() else {
        let _ = s.shutdown().await;
        return;
    };
    let mut route = None;
    let mut development = None;
    let outcome = match tokio::time::timeout(
        REQUEST_DEADLINE,
        read_request(s, uid, &mut route, &mut development),
    )
    .await
    {
        // S5.5 slice 2: the console renew awaits the console's create; its journal batches are short and synchronous
        // (the register route's pattern), so it runs here rather than on a blocking thread
        Ok(Ok(Input::RenewCredential { id, body })) => match host.console.as_ref() {
            // SEAM-17 INV-MGT-34: no console store on this host is an error, never a silent success
            None => Err(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE)),
            Some(c) => c
                .reauthorize(&id, &body, peer, rq)
                .await
                .map(Done::Accepted),
        },
        Ok(Ok(input)) => {
            // every handler reads or writes the journal under its lock: off the async workers
            let host = Arc::clone(host);
            match tokio::task::spawn_blocking(move || match input {
                Input::Claim(req) => host
                    .consume(&req.admin, &req.password, &rq)
                    .map(|r| Done::Claimed(Box::new(r))),
                Input::ClaimInfo => host.renew(&rq).map(Done::Renewed),
                Input::DevelopmentStatus => development_status(&host).map(Done::View),
                Input::Readiness => super::session::readiness_body(&host)
                    .and_then(|b| serde_json::to_vec(&b).ok())
                    .map(Done::View)
                    .ok_or_else(|| Refusal::problem(err::ERR_INTERNAL)),
                Input::RecoveryPolicyGet => host.recovery.get().map(Done::Policy),
                Input::RecoveryPolicySet { if_match, body } => host
                    .recovery
                    .set(&if_match, &body, &rq, host.store.now_unix_ns())
                    .map(Done::Policy),
                Input::Unregister(id) => host
                    .console
                    .as_ref()
                    // SEAM-17 INV-MGT-34: no console store on this host is an error, never a silent success
                    .ok_or_else(|| Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE))
                    .and_then(|c| c.unregister(&id, peer, &rq))
                    .map(|_| Done::NoContent),
                Input::Revoke(id) => host
                    .console
                    .as_ref()
                    // SEAM-17 INV-MGT-34: no console store on this host is an error, never a silent success
                    .ok_or_else(|| Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE))
                    .and_then(|c| c.revoke(&id, peer, &rq))
                    .map(Done::View),
                // served above, never here
                Input::RenewCredential { .. } => Err(Refusal::problem(err::ERR_INTERNAL)),
            })
            .await
            {
                Ok(r) => r,
                Err(_) => Err(Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE)),
            }
        }
        Ok(Err(refusal)) => Err(refusal),
        // an expired deadline: closed, nothing rendered (SEAM-20 §3.21 PreAuthGate precedent)
        Err(_) => Err(Refusal::Close),
    };
    // a local-only refusal on the claim routes is audited (folded per uid and route, SEAM-18 §3.7), after its answer;
    // the status route's refusal is not (`route` stays `None`: no MGT audit_code names it yet; seam note)
    let local_only = route.filter(|_| {
        uid != 0
            && matches!(&outcome, Err(Refusal::Problem { code, .. }) if *code == mgt::MGT_LOCAL_ONLY_OPERATION)
    });
    let bytes = match outcome {
        // both answers carry `cache-control: no-store` ([`response`]); the claim-info secret is in this body only
        Ok(Done::Claimed(body)) => serde_json::to_vec(&body)
            .ok()
            .map(|b| response(201, "Created", "application/json", &b)),
        Ok(Done::Renewed(body)) => serde_json::to_vec(&body)
            .ok()
            .map(|b| response(200, "OK", "application/json", &b)),
        Ok(Done::View(body)) => Some(response(200, reason(200), "application/json", &body)),
        Ok(Done::Policy(crate::recovery::policy::Answer::View { body, generation })) => {
            // SEAM-17 INV-MGT-11: the ETag is the generation; none before a policy exists
            let etag = if generation == 0 {
                String::new()
            } else {
                format!("etag: \"{generation}\"\r\n")
            };
            Some(response_with(
                200,
                reason(200),
                "application/json",
                &etag,
                &body,
            ))
        }
        Ok(Done::Policy(crate::recovery::policy::Answer::Precondition {
            code,
            current_generation,
        })) => {
            let params = std::collections::BTreeMap::from([(
                "current_generation".to_owned(),
                nv_stx_errors::map::problem::ParamValue::Text(current_generation.to_string()),
            )]);
            problem_body_with(code, None, None, &rq.to_text(), None, Some(params)).map(
                |(status, body)| {
                    response(status, reason(status), "application/problem+json", &body)
                },
            )
        }
        Ok(Done::NoContent) => Some(response(204, reason(204), "application/json", &[])),
        // the console renew's 202 (the user code and fingerprint the operator approves with; never the device code)
        Ok(Done::Accepted(body)) => Some(response(202, "Accepted", "application/json", &body)),
        Err(Refusal::Close) => None,
        Err(Refusal::Problem {
            code,
            status,
            field,
            reconcile,
        }) => problem(code, status, field.as_deref(), &rq.to_text(), reconcile),
    };
    if let Some(b) = bytes {
        let _ = s.write_all(&b).await;
    }
    let _ = s.shutdown().await;
    if let Some(route) = local_only {
        let host = Arc::clone(host);
        let _ = tokio::task::spawn_blocking(move || host.refused(uid, route)).await;
    }
    // WP-D1-04 task 6: a development route attempted here is audited after its unknown-route answer
    if let Some(action) = development {
        let host = Arc::clone(host);
        let _ = tokio::task::spawn_blocking(move || host.development_refused(peer, action)).await;
    }
}

/// `GET /local/v1/development` (SEAM-17 §3.18.2, §3.18.3): the development-mode view, read-only.
fn development_status(host: &ClaimHost) -> Result<Vec<u8>, Refusal> {
    // never an empty or default view for a state machine that is not there (SEAM-20 INV-ERR-09)
    let dev = host
        .devmode
        .as_ref()
        .ok_or_else(|| Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE))?;
    let view = dev.view().map_err(Refusal::problem)?;
    serde_json::to_vec(&view).map_err(|_| Refusal::problem(err::ERR_INTERNAL))
}

/// A claim request that passed every refusal before the handler.
struct ClaimInput {
    admin: LoginName,
    password: SecretBytes,
}

/// A request that passed every refusal before its handler.
enum Input {
    /// `POST /local/v1/node/claim`.
    Claim(ClaimInput),
    /// `POST /local/v1/node/claim-info` (no body).
    ClaimInfo,
    /// `GET /local/v1/development`.
    DevelopmentStatus,
    /// `GET /local/v1/readiness`.
    Readiness,
    /// `GET /local/v1/recovery/policy`.
    RecoveryPolicyGet,
    /// `POST /local/v1/recovery/policy`: its If-Match values and its body, unparsed (the handler checks If-Match first).
    RecoveryPolicySet {
        if_match: Vec<String>,
        body: Vec<u8>,
    },
    /// `DELETE /v1/system/console-bindings/{binding_id}`: the binding ID as the path names it (checked by the
    /// handler, so a malformed one is the concealed 404 an unknown one gets).
    Unregister(String),
    /// `POST /v1/system/console-bindings/{binding_id}/credentials/renew` (S5.5 slice 2): the binding ID as the path
    /// names it (checked by the handler) and the body, unparsed.
    RenewCredential { id: String, body: Vec<u8> },
    /// `POST /v1/system/console-bindings/{binding_id}/credentials/revoke` (S5.16 task 5): the binding ID as the path
    /// names it (checked by the handler).
    Revoke(String),
}

/// A handler's answer.
enum Done {
    /// The console renew's `202` body.
    Accepted(Vec<u8>),
    Claimed(Box<ClaimResponse>),
    Renewed(ClaimInfoResponse),
    /// The development-mode view's body (200).
    View(Vec<u8>),
    /// A recovery policy route's answer.
    Policy(crate::recovery::policy::Answer),
    /// No body (204).
    NoContent,
}

/// Reads and checks one request, in SEAM-17 §3.10.5's order. `route` is set once the target names an audited claim
/// route; the development status route leaves it `None`. `development` is set to the audit_code (5, 6) when the path
/// names a development route of `agent.admin.local`, which is refused as an unknown route.
async fn read_request<S: AsyncRead + Unpin>(
    s: &mut S,
    uid: u32,
    route: &mut Option<super::claim_audit::LocalRoute>,
    development: &mut Option<u32>,
) -> Result<Input, Refusal> {
    // 1. the head, for every peer
    // SEAM-17 INV-MGT-57: bounded HTTP/1.1 only, one request, Content-Length framing, no Transfer-Encoding or Expect
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break end;
        }
        if buf.len() > MAX_HEAD_BYTES {
            return Err(Refusal::status(err::ERR_LIMIT_EXCEEDED, 400));
        }
        let n = s.read(&mut chunk).await.map_err(|_| Refusal::Close)?;
        if n == 0 {
            return Err(Refusal::Close);
        }
        buf.extend_from_slice(chunk.get(..n).ok_or(Refusal::Close)?);
    };
    if head_end > MAX_HEAD_BYTES {
        return Err(Refusal::status(err::ERR_LIMIT_EXCEEDED, 400));
    }
    let head = buf.get(..head_end).ok_or(Refusal::Close)?;
    let malformed = || Refusal::problem(err::ERR_MALFORMED_MESSAGE);
    let (method, target) = request_line(head).ok_or_else(malformed)?;
    let headers = parse_headers(head).ok_or_else(malformed)?;
    // WP-D1-04 task 6: the development enable and disable are agent.admin.local's only (SEAM-17 INV-MGT-23); by any
    // method and from any peer they get the unknown route's concealed answer here, and `respond` audits the attempt
    let path = target.split_once('?').map_or(target, |(p, _)| p);
    if let Some(action) = super::admin::development_action(path) {
        *development = Some(action);
        return Err(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND));
    }
    // the development status route (SEAM-17 §3.10.4: LocalOnly, node-root on this socket; SEAM-12 INV-NET-36)
    if target == DEVELOPMENT_STATUS_PATH {
        // SEAM-17 OD-MGT-13: only uid 0 reads it; a non-root peer is refused before anything else is checked
        if uid != 0 {
            return Err(Refusal::problem(mgt::MGT_LOCAL_ONLY_OPERATION));
        }
        if method != "GET" {
            return Err(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND));
        }
        // a GET carries no body: no framing header, and nothing after the head
        if headers.has("transfer-encoding")
            || headers.has("expect")
            || !matches!(headers.all("content-length").as_slice(), [] | ["0"])
            || buf.len() != head_end.saturating_add(4)
        {
            return Err(malformed());
        }
        return Ok(Input::DevelopmentStatus);
    }
    // the readiness probe the supervision profile names (SEAM-19 §3.7 `core.readiness`): a bodiless GET from uid 0
    if target == READINESS_PATH {
        // SEAM-17 OD-MGT-13: `/local/v1/*` is node-root only (group membership does not authenticate here), and the
        // TLS `GET /v1/readiness` needs a session; a non-root peer is refused before anything else is checked
        if uid != 0 {
            return Err(Refusal::problem(mgt::MGT_LOCAL_ONLY_OPERATION));
        }
        if method != "GET" {
            return Err(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND));
        }
        if headers.has("transfer-encoding")
            || headers.has("expect")
            || !matches!(headers.all("content-length").as_slice(), [] | ["0"])
            || buf.len() != head_end.saturating_add(4)
        {
            return Err(malformed());
        }
        return Ok(Input::Readiness);
    }
    // the recovery policy routes (SEAM-17 §3.10.4, §3.19: LocalOnly, node-root on this socket); logic in crate::recovery
    if target == nv_stx_mgmt_api::recovery::LOCAL_RECOVERY_POLICY_PATH {
        // a non-root refusal of the mutation is audited under its audit_code; the read row has none (residual)
        *route = (method != "GET").then_some(super::claim_audit::LocalRoute::RecoveryPolicy);
        // SEAM-17 OD-MGT-13: only uid 0 (node-root), refused before its body is read (CT-MGT-77 order)
        if uid != 0 {
            return Err(Refusal::problem(mgt::MGT_LOCAL_ONLY_OPERATION));
        }
        return match method {
            "GET" => {
                if headers.has("transfer-encoding")
                    || headers.has("expect")
                    || !matches!(headers.all("content-length").as_slice(), [] | ["0"])
                    || buf.len() != head_end.saturating_add(4)
                {
                    return Err(malformed());
                }
                Ok(Input::RecoveryPolicyGet)
            }
            "POST" => {
                let body =
                    crate::recovery::policy::read_post_body(s, &headers, &buf, head_end).await?;
                let if_match = headers
                    .all("if-match")
                    .into_iter()
                    .map(str::to_owned)
                    .collect();
                Ok(Input::RecoveryPolicySet { if_match, body })
            }
            _ => Err(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND)),
        };
    }
    // S5.5 slice 2: the console renew (SEAM-17 §3.17.2 "Renew credential"; registry row
    // system.console_bindings.credentials_renew, LocalOnly): node-root on this socket only, a small JSON body, no key
    if method == "POST"
        && let Some(id) = path
            .strip_prefix(super::console::CONSOLE_BINDINGS_ITEM_PREFIX)
            .and_then(|r| r.strip_suffix(super::console::reauth::RENEW_SUFFIX))
    {
        // SEAM-17 OD-MGT-13: only uid 0 (node-root) reaches a LocalOnly route
        if uid != 0 {
            return Err(Refusal::problem(mgt::MGT_LOCAL_ONLY_OPERATION));
        }
        if headers.has("transfer-encoding") || headers.has("expect") {
            return Err(malformed());
        }
        let declared = match headers.all("content-length").as_slice() {
            [one] if !one.is_empty() && one.bytes().all(|b| b.is_ascii_digit()) => one
                .parse::<usize>()
                .map_err(|_| Refusal::status(err::ERR_LIMIT_EXCEEDED, 413))?,
            _ => return Err(malformed()),
        };
        if declared > super::console::reauth::MAX_RENEW_BODY {
            return Err(Refusal::status(err::ERR_LIMIT_EXCEEDED, 413));
        }
        let mut body: Vec<u8> = buf
            .get(head_end.saturating_add(4)..)
            .unwrap_or_default()
            .to_vec();
        let mut chunk = [0u8; 1024];
        while body.len() < declared {
            let n = s.read(&mut chunk).await.map_err(|_| Refusal::Close)?;
            if n == 0 {
                return Err(Refusal::Close);
            }
            body.extend_from_slice(chunk.get(..n).ok_or(Refusal::Close)?);
        }
        // a byte already received after the declared body (a pipelined request)
        if body.len() != declared {
            return Err(malformed());
        }
        return Ok(Input::RenewCredential {
            id: id.to_owned(),
            body,
        });
    }
    // S5.16 task 5: the console credential revoke (SEAM-17 §3.17.2 "Revoke credential"; registry row
    // system.console_bindings.revoke, LocalOnly): node-root on this socket only, no body; works with the console offline
    if method == "POST"
        && let Some(id) = path
            .strip_prefix(super::console::CONSOLE_BINDINGS_ITEM_PREFIX)
            .and_then(|r| r.strip_suffix(super::console::REVOKE_SUFFIX))
    {
        // SEAM-17 OD-MGT-13: only uid 0 (node-root) reaches a LocalOnly route
        if uid != 0 {
            return Err(Refusal::problem(mgt::MGT_LOCAL_ONLY_OPERATION));
        }
        // no body (the row's body kind is none): no framing header, and nothing after the head
        if headers.has("transfer-encoding")
            || headers.has("expect")
            || !matches!(headers.all("content-length").as_slice(), [] | ["0"])
            || buf.len() != head_end.saturating_add(4)
        {
            return Err(malformed());
        }
        return Ok(Input::Revoke(id.to_owned()));
    }
    // WP-D1-01 S2.1: the console unregister (SEAM-17 §3.17.2; registry row system.console_bindings.delete, LocalOnly):
    // node-root on this socket only; the network listener conceals it and the console channel refuses it
    if method == "DELETE"
        && let Some(id) = path.strip_prefix(super::console::CONSOLE_BINDINGS_ITEM_PREFIX)
    {
        // SEAM-17 OD-MGT-13: only uid 0 (node-root) reaches a LocalOnly route
        if uid != 0 {
            return Err(Refusal::problem(mgt::MGT_LOCAL_ONLY_OPERATION));
        }
        // no body (the row's body kind is none): no framing header, and nothing after the head
        if headers.has("transfer-encoding")
            || headers.has("expect")
            || !matches!(headers.all("content-length").as_slice(), [] | ["0"])
            || buf.len() != head_end.saturating_add(4)
        {
            return Err(malformed());
        }
        return Ok(Input::Unregister(id.to_owned()));
    }
    // 2. a non-root peer on a claim route, before its body is read (SEAM-17 §3.10.4, CT-MGT-77)
    let this = match target {
        LOCAL_CLAIM_PATH => super::claim_audit::LocalRoute::Claim,
        LOCAL_CLAIM_INFO_PATH => super::claim_audit::LocalRoute::ClaimInfo,
        _ => return Err(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND)),
    };
    *route = Some(this);
    // SEAM-17 OD-MGT-13: only uid 0 (node-root) reaches a LocalOnly route; `respond` audits the refusal
    if uid != 0 {
        return Err(Refusal::problem(mgt::MGT_LOCAL_ONLY_OPERATION));
    }
    // 3. uid 0 only from here
    if method != "POST" {
        return Err(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND));
    }
    if headers.has("transfer-encoding") || headers.has("expect") {
        return Err(malformed());
    }
    let declared = match headers.all("content-length").as_slice() {
        [one] if !one.is_empty() && one.bytes().all(|b| b.is_ascii_digit()) => one
            .parse::<usize>()
            .map_err(|_| Refusal::status(err::ERR_LIMIT_EXCEEDED, 413))?,
        _ => return Err(malformed()),
    };
    if declared > MAX_BODY_BYTES {
        return Err(Refusal::status(err::ERR_LIMIT_EXCEEDED, 413));
    }
    match headers.all("idempotency-key").as_slice() {
        [] => return Err(Refusal::problem(err::ERR_IDEMPOTENCY_KEY_REQUIRED)),
        [k] if valid_idempotency_key(k) => {}
        _ => return Err(Refusal::problem(err::ERR_IDEMPOTENCY_KEY_INVALID)),
    }
    let body_start = head_end.saturating_add(4);
    let mut body: Vec<u8> = buf.get(body_start..).unwrap_or_default().to_vec();
    while body.len() < declared {
        let n = s.read(&mut chunk).await.map_err(|_| Refusal::Close)?;
        if n == 0 {
            return Err(Refusal::Close);
        }
        body.extend_from_slice(chunk.get(..n).ok_or(Refusal::Close)?);
    }
    // a byte already received after the declared body (a pipelined request)
    if body.len() != declared {
        return Err(malformed());
    }
    // claim-info has no body (SEAM-17 §3.10.5): a non-empty one is 400, and nothing is renewed
    if this == super::claim_audit::LocalRoute::ClaimInfo {
        return if declared == 0 {
            Ok(Input::ClaimInfo)
        } else {
            Err(malformed())
        };
    }
    // one JSON object with exactly the two members (serde would also take the array form of a struct)
    let value: serde_json::Value = serde_json::from_slice(&body).map_err(|_| malformed())?;
    if !value.is_object() {
        return Err(malformed());
    }
    let req: ClaimRequest = serde_json::from_value(value).map_err(|_| malformed())?;
    let admin = LoginName::new(&req.admin).map_err(|_| Refusal::field("admin"))?;
    // Per SEAM-14 §3.4, 15-256 bytes of UTF-8; the value is never echoed
    let password = SecretBytes::new_password(req.password.expose().as_bytes())
        .map_err(|_| Refusal::field("password"))?;
    Ok(Input::Claim(ClaimInput { admin, password }))
}

/// SEAM-20 §3.16: 16-128 bytes (SEAM-17's bound, `nv_stx_mgmt_api::operation`'s `MIN_IDEMPOTENCY_KEY_BYTES` and
/// `MAX_IDEMPOTENCY_KEY_BYTES`) of `[A-Za-z0-9._~-]`. A key outside it is refused, never truncated.
pub(crate) fn valid_idempotency_key(k: &str) -> bool {
    use nv_stx_mgmt_api::operation::{MAX_IDEMPOTENCY_KEY_BYTES, MIN_IDEMPOTENCY_KEY_BYTES};
    (MIN_IDEMPOTENCY_KEY_BYTES..=MAX_IDEMPOTENCY_KEY_BYTES).contains(&k.len())
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'))
}

/// The header lines after the request line, names lowercased.
pub(crate) struct Headers(Vec<(String, String)>);

impl Headers {
    /// Headers built by the card itself, names lowercase (a console channel request, WP-D1-02 E1).
    pub(crate) fn from_pairs(pairs: Vec<(String, String)>) -> Self {
        Self(pairs)
    }
    pub(crate) fn has(&self, name: &str) -> bool {
        self.0.iter().any(|(n, _)| n == name)
    }
    pub(crate) fn all(&self, name: &str) -> Vec<&str> {
        self.0
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

/// `None` for any malformed header line (no colon, an empty or non-token name, obs-fold, non-ASCII).
pub(crate) fn parse_headers(head: &[u8]) -> Option<Headers> {
    let text = std::str::from_utf8(head).ok()?;
    let mut out = Vec::new();
    for line in text.split("\r\n").skip(1) {
        let (name, value) = line.split_once(':')?;
        let token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
        if name.is_empty() || !name.bytes().all(token) {
            return None;
        }
        let value = value.trim_matches(|c| c == ' ' || c == '\t');
        if !value
            .bytes()
            .all(|b| b == b'\t' || (0x20..0x7f).contains(&b))
        {
            return None;
        }
        out.push((name.to_ascii_lowercase(), value.to_owned()));
    }
    Some(Headers(out))
}

pub(crate) fn response(status: u16, reason: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
    response_with(status, reason, content_type, "", body)
}

/// A response with `extra` header lines (each ending in CRLF) before the blank line.
pub(crate) fn response_with(
    status: u16,
    reason: &str,
    content_type: &str,
    extra: &str,
    body: &[u8],
) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\n\
         cache-control: no-store\r\n{extra}connection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

pub(crate) fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        412 => "Precondition Failed",
        413 => "Content Too Large",
        422 => "Unprocessable Content",
        428 => "Precondition Required",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

/// The complete problem response for `code` (SEAM-20 §3.21 document; SEAM-17 §3.8).
fn problem(
    code: ErrorCode,
    status: Option<u16>,
    field: Option<&str>,
    request_id: &str,
    reconcile: Option<ProblemReconcile>,
) -> Option<Vec<u8>> {
    let (status, body) =
        problem_body_reconciled(code, status, field, request_id, None, None, reconcile)?;
    Some(response(
        status,
        reason(status),
        "application/problem+json",
        &body,
    ))
}

/// The kind a management problem renders as its `code` (and `type`, `title`): the detail code's own kind (SEAM-20
/// §3.21), with one documented exception. Every problem this module renders answers a management route (SEAM-17:
/// `agent.mgmt`, `agent.mgmt.cluster`, the local sockets), never S3 or an internal wire.
// SEAM-20 OD-ERR-18: interim (b) (SEAM-17 §3.8): on management routes metadata quorum loss is `code =
// dependency_unavailable` with `detail_code = MD_QUORUM_UNAVAILABLE`, which still tells it from a dependency outage
// (CT-ERR-09); S3 and internal wires keep kind `quorum_unavailable` (they render elsewhere). Only the code and title
// change: status 503, retry class and effect stay MD_QUORUM_UNAVAILABLE's
pub(crate) fn management_kind(entry: &registry::CodeEntry) -> ErrorKind {
    if entry.code() == md::MD_QUORUM_UNAVAILABLE {
        ErrorKind::DependencyUnavailable
    } else {
        entry.kind()
    }
}

/// The status and SEAM-20 §3.21 problem document of `code`; `after_ms` fills `retry.after_ms`.
pub(crate) fn problem_body(
    code: ErrorCode,
    status: Option<u16>,
    field: Option<&str>,
    request_id: &str,
    after_ms: Option<u64>,
) -> Option<(u16, Vec<u8>)> {
    problem_body_with(code, status, field, request_id, after_ms, None)
}

/// [`problem_body`] with `params` (SEAM-20 §3.21; for example SEAM-17 §3.18.2's `params.reasons[]`).
pub(crate) fn problem_body_with(
    code: ErrorCode,
    status: Option<u16>,
    field: Option<&str>,
    request_id: &str,
    after_ms: Option<u64>,
    params: Option<std::collections::BTreeMap<String, nv_stx_errors::map::problem::ParamValue>>,
) -> Option<(u16, Vec<u8>)> {
    problem_body_reconciled(code, status, field, request_id, after_ms, params, None)
}

/// [`problem_body_with`] with the `reconcile` reference the call site chose (SEAM-20 INV-ERR-13). A code whose effect is
/// `unknown` renders only with one; without it the document fails `Problem::check` and nothing is rendered. A `field`
/// that starts with `/` is a JSON Pointer ([`Refusal::pointer`]): its `field_id` and `pointer` are the pointer itself,
/// serialized as any JSON string; every other `field` is a member name, rendered as before.
pub(crate) fn problem_body_reconciled(
    code: ErrorCode,
    status: Option<u16>,
    field: Option<&str>,
    request_id: &str,
    after_ms: Option<u64>,
    params: Option<std::collections::BTreeMap<String, nv_stx_errors::map::problem::ParamValue>>,
    reconcile: Option<ProblemReconcile>,
) -> Option<(u16, Vec<u8>)> {
    let entry = registry::lookup(code)?;
    let shown = management_kind(entry);
    let kind = shown.public_code();
    let status = status.unwrap_or_else(|| http_status_for(entry));
    let p = Problem {
        type_uri: format!("urn:nv-stx:problem:{kind}"),
        title: shown.title().to_owned(),
        status,
        code: kind.to_owned(),
        // SEAM-20 INV-ERR-06: a concealed rejection never names itself
        detail_code: (!CONCEALED_CODES.contains(&entry.name())).then(|| entry.name().to_owned()),
        detail: entry.message().to_owned(),
        request_id: request_id.to_owned(),
        retry: ProblemRetry {
            class: entry.retry(),
            after_ms,
        },
        effect: entry.effect(),
        reconcile,
        operation_id: None,
        // Per SEAM-17 §3.10.5, the field is named, its value never echoed
        field_errors: field
            .map(|f| {
                vec![FieldError {
                    code: entry.name().to_owned(),
                    field_id: f.to_owned(),
                    pointer: field_pointer(f),
                    schema_digest: String::new(),
                    constraint: match f {
                        "password" => "15-256 bytes of UTF-8".to_owned(),
                        "mechanism" => "\"local\"".to_owned(),
                        "total_size" => "1 to 2147483648 bytes".to_owned(),
                        "expires_in_s" => "1 to 604800 seconds".to_owned(),
                        "offset" => {
                            "a decimal byte offset; offset + length within total_size".to_owned()
                        }
                        "nv-stx-chunk-sha256" => {
                            "the lowercase hex SHA-256 of the chunk's bytes".to_owned()
                        }
                        "console_url" => {
                            "https://, at most 2048 bytes, a DNS host of at most 253 bytes, no userinfo"
                                .to_owned()
                        }
                        "expected_trust" => {
                            "ca_sha256 and spki_sha256: 64 lowercase hex characters".to_owned()
                        }
                        "requested_groups" => {
                            "at most 16 unique SEAM-23 §3.5.3 action-group names".to_owned()
                        }
                        "keys" => "1-8 keys, each {\"alg\":\"ed25519\",\"public_key\":<unpadded base64url of 32 bytes>}, no key twice"
                            .to_owned(),
                        "reason" | "disposable_data_area" => {
                            "1-256 bytes of printable ASCII".to_owned()
                        }
                        // WP-D1-03 T6a: the core-upgrade plan (SEAM-17 §3.15; XO ruling, 9 November 2026)
                        "expected_config_generation" => {
                            "required: a canonical decimal string; \"0\" when no config is applied".to_owned()
                        }
                        // S2.2 task 7b: the service-upgrade plan names the same two members, for a native-dependency
                        "staged_artifact_digest" => {
                            "the digest of a verified artifact of the request's artifact_kind staged on this node"
                                .to_owned()
                        }
                        "artifact_kind" => {
                            "\"core\" on /v1/system/upgrades, \"native-dependency\" on /v1/system/service-upgrades"
                                .to_owned()
                        }
                        // the plugin-installation create: the release must be a provider (SEAM-17 §3.14.2)
                        "release.artifact_digest" => {
                            "the digest of a verified provider artifact staged on this node".to_owned()
                        }
                        // S2.2 task 5d-a: the installation removal's query
                        "teardown" => {
                            "at most one teardown=drain or teardown=cancel, nothing else in the query"
                                .to_owned()
                        }
                        "drain" => {
                            "{\"mode\":\"not_required\"} or {\"mode\":\"required\",\"deadline_s\":1 or more}"
                                .to_owned()
                        }
                        // S2.12: the external-evidence import (agent.admin.local); `params.item` names the item
                        "items" => "1-16 evidence items".to_owned(),
                        "items.original_source" => "\"os\" or \"ssh\"".to_owned(),
                        "items.original_time" => {
                            "YYYY-MM-DDTHH:MM:SS.sssZ, after 1970 and at most 5 s ahead of the card's clock"
                                .to_owned()
                        }
                        "items.dev_session" => "a DevSessionId (ds_...)".to_owned(),
                        "items.card" => "this node's NodeId (nd_...)".to_owned(),
                        "items.action" => "\"inspect\" or \"restart\"".to_owned(),
                        "items.command" => "1-256 bytes of printable ASCII".to_owned(),
                        "items.body" => {
                            "1-16384 bytes of text: no control character but tab, line feed and carriage return"
                                .to_owned()
                        }
                        // EX-D0-04 configure: a JSON Pointer field (Refusal::pointer) names a setting of the
                        // installation's release descriptor; the rule is the descriptor's, never the value
                        p if p.starts_with('/') => {
                            "a setting the release descriptor's system scope declares, with a value its schema admits"
                                .to_owned()
                        }
                        // WP-D3-22 task 3: a sink-document path's rule comes from its SEAM-18 owner crate
                        _ => nv_stx_telemetry::export::sink::field_constraint(f)
                            .unwrap_or("1-64 bytes of [a-z0-9._-], starting with a letter or digit")
                            .to_owned(),
                    },
                    correction: String::new(),
                }]
            })
            .unwrap_or_default(),
        params,
        guard: None,
        origin: None,
        vendor: None,
    };
    Some((status, serde_json::to_vec(&p).ok()?))
}

/// The RFC 6901 pointer of a refused field: `/<field>`, for an indexed path such as `sinks[3].endpoint` (WP-D3-22
/// task 3) `/sinks/3/endpoint`, and for a member path such as `release.artifact_digest` `/release/artifact_digest`.
fn field_pointer(f: &str) -> String {
    // EX-D0-04 configure: a field that is already a JSON Pointer (Refusal::pointer) is its own pointer
    if f.starts_with('/') {
        f.to_owned()
    } else if f.contains('[') {
        format!(
            "/{}",
            f.replace('[', "/").replace("].", "/").replace(']', "")
        )
    } else {
        format!("/{}", f.replace('.', "/"))
    }
}

/// The longest JSON Pointer a problem's `field` carries, in bytes (the coordinator's term (b) of 24 November 2026; the
/// same bound as a changed path of `ext.installation.configured`).
pub(crate) const MAX_FIELD_POINTER_BYTES: usize = 256;

/// What a problem's `field` carries instead of a pointer it may not echo (terms (b) and (c)): a fixed text, itself a
/// valid JSON Pointer that names no setting (the lint's property names are `[a-z][a-z0-9_]*`).
pub(crate) const FIELD_POINTER_PLACEHOLDER: &str = "/…";

/// The `field` of a problem naming the request's own JSON Pointer `p` (EX-D0-04 configure; the coordinator's terms of
/// 24 November 2026): `p` itself when it is a valid RFC 6901 pointer naming a member (it starts with `/`, every `~` is
/// followed by `0` or `1`) of at most [`MAX_FIELD_POINTER_BYTES`] bytes with no control character; otherwise
/// [`FIELD_POINTER_PLACEHOLDER`], whole, never `p` cut short. The caller passes only a path the request sent (a declared
/// key or the undeclared path itself), never a value, a default or another installation's key; the problem document
/// then serializes it as any JSON string (quotes and backslashes escaped).
pub(crate) fn problem_pointer(p: &str) -> String {
    let b = p.as_bytes();
    let valid = p.len() <= MAX_FIELD_POINTER_BYTES
        && b.first() == Some(&b'/')
        && !p.chars().any(char::is_control)
        && b.iter()
            .enumerate()
            .filter(|(_, c)| **c == b'~')
            .all(|(i, _)| matches!(b.get(i..).and_then(|t| t.get(1)), Some(b'0' | b'1')));
    if valid {
        p.to_owned()
    } else {
        FIELD_POINTER_PLACEHOLDER.to_owned()
    }
}

#[cfg(test)]
pub(crate) mod tests;
