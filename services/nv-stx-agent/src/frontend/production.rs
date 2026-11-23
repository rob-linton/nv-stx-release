//! S5.8 slice 9: the production halves of the frontend reconciler (module docs of [`super`]): CP-023's closed internal
//! op as the source, the frontend directory's candidate file and the helper's reload as the applier, the J1 audit sink,
//! and the `frontend-reconcile` thread.
//!
//! **The fetch** (SEAM-14 owner ruling, nv-stx7, 20 Nov 2026 (S5.8 slice 9, option b)). The request rides
//! `METHOD_FRONTEND_CONFIG_INTERNAL` on CP-023's supervised `nvpv/1` session, which CP-023 accepted only from the
//! agent's account (`SO_PEERCRED`, `nv_stx_provider_sdk::nvpv::serve_session`). It carries the request ID, the agent's
//! own cluster (from its verified trust bundle; storage holds it to its own catalog) and nothing else: no principal,
//! chain, group, frontend, key or body. It never builds a `RequestContext` or `PrincipalContext` and never asks
//! storage's evaluate. The one nested request CP-023 may make is exactly `metadata.ingress_group.get` under
//! `[System(<this cluster>)]` with this request's ID and no principal, key, field 3 or field 14; anything else is a
//! protocol violation, the session is closed and nothing is relayed. The match goes to storage's Metadata role under
//! origin `(0x0101, cp-023, <the session's admitted release>)`, the origin the kernel's ingress-group read grant is
//! minted for.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nv_stx_config::helper::{
    self as hq, FRONTEND_UNIT, HelperAction, HelperRequest, Outcome, UnitOp,
};
use nv_stx_extension_api::provider_channel::host::{NestedAnswer, NestedRequest};
use nv_stx_mgmt_api::dispatch::{
    self, DEADLINE_NO_WALL_CLOCK, DispatchRequest, METHOD_METADATA_DISPATCH,
    OPERATION_FRONTEND_CONFIG_INTERNAL, ScopeKind, ScopeRef,
};
use nv_stx_mgmt_api::scc::{HOST_METHOD_METADATA_DISPATCH, HandlerRole, ProviderOrigin};
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::{ClusterId, IngressGroupId, NodeId, OperationId};
use prost::Message as _;

use super::{
    Applied, Apply, Binding, Change, ChangeAudit, FetchError, Fetched, FrontendSource,
    InternalRoute, Pass, Reconciler,
};
use crate::journal::store::Store;
use crate::mgmt::cluster_dispatch::RouteFailure;
use crate::mgmt::cluster_session::{SccFailure, StorageScc};
use crate::mgmt::listener::OsEntropy;

/// The inner read CP-023 sends for the internal op (storage's allowlist row for CP-023).
pub(crate) const INNER_GET: &str = "metadata.ingress_group.get";
/// The relay's origin instance: CP-023.
const CP023: &str = "cp-023";
/// The read's one path parameter.
const PARAM_INGRESS_GROUP_ID: &str = "ingress_group_id";

/// CP-023's closed internal op as the reconciler's source (module docs).
pub(crate) struct Cp023Source {
    pub(crate) route: Arc<dyn InternalRoute>,
    pub(crate) storage: Arc<dyn StorageScc>,
    /// The agent's own cluster, from its verified trust bundle.
    pub(crate) cluster: ClusterId,
}

/// The `{text, digest, revision}` answer, strictly.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    text: String,
    digest: String,
    revision: String,
}

/// A fresh, non-zero request ID from the OS CSPRNG.
fn request_id() -> Option<[u8; 16]> {
    let mut id = [0u8; 16];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut id).ok()?;
    (id != [0; 16]).then_some(id)
}

/// Whether the nested request `body` is exactly the internal op's read (module docs): `None` when it may be relayed.
pub(crate) fn nested_refusal(
    body: &[u8],
    own_id: &[u8; 16],
    cluster: &ClusterId,
) -> Option<&'static str> {
    let Ok(r) = dispatch::decode_request(body) else {
        return Some("a nested request that does not decode");
    };
    // SEAM-14 INV-AUZ-15: the internal op reads only its own scope; no principal ever rides it
    let chain_ok = matches!(r.target_chain.as_slice(),
        [ScopeRef { kind, id }] if *kind == ScopeKind::System as i32 && id.as_slice() == cluster.as_bytes());
    let params_ok = matches!(r.path_params.as_slice(), [p] if p.name == PARAM_INGRESS_GROUP_ID);
    if r.operation != INNER_GET
        || r.request_id.as_slice() != own_id
        || r.principal.is_some()
        || r.idempotency.is_some()
        || r.authority.is_some()
        || r.principal_state_generation != 0
        || r.if_match.is_some()
        || !r.query.is_empty()
        || !r.body.is_empty()
        || !chain_ok
        || !params_ok
    {
        return Some("a nested request outside the internal op's one read");
    }
    None
}

impl FrontendSource for Cp023Source {
    fn fetch(&self) -> Result<Fetched, FetchError> {
        let id = request_id()
            .ok_or_else(|| FetchError::Unavailable("no request ID from the CSPRNG".into()))?;
        // SEAM-14 INV-AUZ-15: no principal and no scope field: CP-023 resolves the binding from its own drop-in
        let request = DispatchRequest {
            request_id: id.to_vec(),
            operation: OPERATION_FRONTEND_CONFIG_INTERNAL.to_owned(),
            authority: Some(dispatch::AuthorityScope {
                kind: dispatch::AuthorityKind::Cluster as i32,
                id: self.cluster.as_bytes().to_vec(),
            }),
            deadline_unix_ms: DEADLINE_NO_WALL_CLOCK,
            ..DispatchRequest::default()
        };
        let storage = Arc::clone(&self.storage);
        let cluster = self.cluster;
        let mut relay = move |digest: &[u8; 32], n: NestedRequest<'_>| -> NestedAnswer {
            if n.method != METHOD_METADATA_DISPATCH {
                return NestedAnswer::Violation("a host method outside the internal op");
            }
            if let Some(why) = nested_refusal(n.body, &id, &cluster) {
                tracing::warn!(
                    f.reason = why,
                    "frontend: CP-023's nested request is refused; session closed"
                );
                return NestedAnswer::Violation(why);
            }
            let origin = ProviderOrigin {
                provider_code: HOST_METHOD_METADATA_DISPATCH,
                provider: CP023.to_owned(),
                release_digest: digest.to_vec(),
                route_operation: String::new(),
            };
            match storage.forward(HandlerRole::Metadata, &id, n.body, origin) {
                Ok(answer) => NestedAnswer::Respond(Ok(answer.encode_to_vec())),
                Err(SccFailure::Busy | SccFailure::NotSent) => {
                    NestedAnswer::Respond(Err("ERR_DEPENDENCY_UNAVAILABLE"))
                }
                Err(SccFailure::Unknown) => NestedAnswer::Respond(Err("ERR_OUTCOME_UNKNOWN")),
            }
        };
        let r = match self.route.internal(&request, &mut relay) {
            Ok(r) => r,
            Err(RouteFailure::NotSent) => {
                return Err(FetchError::Unavailable(
                    "CP-023's session is not held".into(),
                ));
            }
            Err(RouteFailure::Unknown) => {
                return Err(FetchError::Unavailable("CP-023 did not answer".into()));
            }
            Err(RouteFailure::Refused(code)) => return Err(FetchError::Refused(code.to_string())),
        };
        decode_answer(&r)
    }
}

/// CP-023's answer as a [`Fetched`]: a 200 with exactly `{text, digest, revision}`, else its problem's code.
///
/// # Errors
/// [`FetchError::Refused`] for a problem; [`FetchError::Malformed`] for a 200 that is not the answer.
pub(crate) fn decode_answer(r: &dispatch::DispatchResponse) -> Result<Fetched, FetchError> {
    if r.status != 200 {
        let code = serde_json::from_slice::<serde_json::Value>(&r.body)
            .ok()
            .and_then(|v| v.get("detail_code")?.as_str().map(str::to_owned))
            .unwrap_or_else(|| format!("status {}", r.status));
        return Err(FetchError::Refused(code));
    }
    let a: Answer =
        serde_json::from_slice(&r.body).map_err(|_| FetchError::Malformed("not the answer"))?;
    let revision = a
        .revision
        .parse::<u64>()
        .ok()
        .filter(|v| *v > 0 && a.revision == v.to_string())
        .ok_or(FetchError::Malformed("revision"))?;
    if a.digest.len() != 64
        || !a
            .digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(FetchError::Malformed("digest"));
    }
    Ok(Fetched {
        text: a.text,
        digest: a.digest,
        revision,
    })
}

/// The persisted development epoch while the node is in Development (`None` in production), for the audit mode stamp.
pub(crate) type DevelopmentNow = Arc<dyn Fn() -> Option<DevelopmentEpoch> + Send + Sync>;

/// The J1 audit sink (XO ruling R2): each change is one `mgt.frontend_config.internal_read` event through the host
/// journal's audit-only door ([`super::audit`]), and the same change as one structured log line. It blocks on one
/// `fdatasync`; the reconcile thread is off the runtime.
pub(crate) struct JournalAudit {
    pub(crate) journal: Arc<Mutex<Store>>,
    pub(crate) node: NodeId,
    pub(crate) development: DevelopmentNow,
}

/// Nanoseconds since the Unix epoch now (0 before it, never expected).
#[allow(
    clippy::disallowed_methods,
    reason = "S5.8 slice 9: the change record's occurred_unix_ns, stamped clock Unqualified (as every agent J1 record); \
              no SEAM-06 trusted time in the agent yet, and nothing is decided on it"
)]
fn now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
        .unwrap_or(0)
}

/// Writes `change` of `group` as one J1 record into `journal` for `node` at `occurred_unix_ns`.
///
/// # Errors
/// The record could not be built or written: nothing is recorded.
pub(crate) fn write_change(
    journal: &Mutex<Store>,
    node: &NodeId,
    occurred_unix_ns: i64,
    group: &IngressGroupId,
    change: &Change,
    development: Option<DevelopmentEpoch>,
) -> Result<(), String> {
    let ev = super::audit::decoded(
        *node.as_bytes(),
        occurred_unix_ns,
        group,
        change,
        development,
    )?;
    journal
        .lock()
        .map_err(|_| "the host journal's lock is poisoned".to_owned())?
        .append_audit_event(&ev)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

impl ChangeAudit for JournalAudit {
    fn record(&self, binding: &Binding, change: &Change) -> Result<(), String> {
        write_change(
            &self.journal,
            &self.node,
            now_ns(),
            &binding.group,
            change,
            (self.development)(),
        )?;
        match change {
            Change::Applied { prior, revision } => tracing::info!(
                audit = "mgt.frontend_config.internal_read",
                actor = "agent",
                f.ingress_group = %binding.group,
                f.frontend = binding.frontend.as_str(),
                f.outcome = "applied",
                f.prior_revision = prior,
                f.revision = revision,
                "frontend: a new rendering is live (HAProxy reloaded)"
            ),
            Change::Refused { code } => tracing::warn!(
                audit = "mgt.frontend_config.internal_read",
                actor = "agent",
                f.ingress_group = %binding.group,
                f.frontend = binding.frontend.as_str(),
                f.outcome = "refused",
                f.code = code,
                "frontend: the reconcile is refused; HAProxy keeps its configuration"
            ),
        }
        Ok(())
    }
}

/// The candidate's file name: the only file the agent writes for HAProxy (`haproxy.cfg` is the unit's `ExecReload`'s).
pub(crate) const CANDIDATE_FILE: &str = "haproxy.cfg.new";
/// The applied record's file name.
pub(crate) const APPLIED_FILE: &str = "applied.json";
/// How long a reload's result is waited for.
const RELOAD_WAIT: Duration = Duration::from_secs(60);
/// The largest `applied.json` read.
const MAX_APPLIED_BYTES: u64 = 4096;

/// The journal sequence and persisted development epoch a helper request is bound to.
pub(crate) type HelperInputs =
    Arc<dyn Fn() -> (Option<u64>, Option<DevelopmentEpoch>) + Send + Sync>;

/// The frontend directory and the helper's queue (module docs of [`super`]).
pub(crate) struct DiskApply {
    /// `/var/lib/nv-stx/services/frontend` (the kit's; never created here).
    pub(crate) dir: PathBuf,
    /// The root the rendering's absolute file paths are resolved under: `/` in production (a test's directory in
    /// tests). The paths reaching it are only the two the checks admitted (this group's pem and the CA).
    pub(crate) fs_root: PathBuf,
    /// `<runtime>/helper/queue`.
    pub(crate) queue: PathBuf,
    /// `<runtime>/helper/results`.
    pub(crate) results: PathBuf,
    pub(crate) node: NodeId,
    pub(crate) inputs: HelperInputs,
    pub(crate) reload_wait: Duration,
}

/// Writes `bytes` to `dir/tmp` with `fsync`, renames it to `dir/name` and `fsync`s `dir`.
fn atomic_write(dir: &Path, tmp: &str, name: &str, bytes: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let t = dir.join(tmp);
    let _ = std::fs::remove_file(&t);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .open(&t)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&t, dir.join(name))?;
    std::fs::File::open(dir)?.sync_all()
}

/// Reads at most `max` bytes of `path`.
fn read_bounded(path: &Path, max: u64) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let f = std::fs::File::open(path).ok()?;
    let mut b = Vec::new();
    f.take(max.saturating_add(1)).read_to_end(&mut b).ok()?;
    (u64::try_from(b.len()).ok()? <= max).then_some(b)
}

impl Apply for DiskApply {
    fn file_present(&self, path: &str) -> Result<bool, String> {
        // XO ruling R1: existence from metadata only (one stat(2); traverse permission on the directories suffices):
        // the key material is never opened or read, and no directory is listed
        let rel = path
            .strip_prefix('/')
            .ok_or_else(|| "not an absolute path".to_owned())?;
        match std::fs::metadata(self.fs_root.join(rel)) {
            Ok(m) => Ok(m.is_file()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.kind().to_string()),
        }
    }

    fn write_new(&self, text: &str) -> Result<(), String> {
        use std::os::unix::fs::OpenOptionsExt as _;
        // the directory is the kit's: writable by the agent and by nvstx-frontend, its group inherited by the candidate
        let p = self.dir.join(CANDIDATE_FILE);
        let _ = std::fs::remove_file(&p);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o640)
            .open(&p)
            .map_err(|e| e.to_string())?;
        f.write_all(text.as_bytes())
            .and_then(|()| f.sync_all())
            .map_err(|e| e.to_string())?;
        drop(f);
        // the candidate's directory entry is durable before the unit's ExecReload renames it
        std::fs::File::open(&self.dir)
            .and_then(|d| d.sync_all())
            .map_err(|e| e.to_string())
    }

    fn discard_new(&self) {
        let _ = std::fs::remove_file(self.dir.join(CANDIDATE_FILE));
    }

    fn reload(&self) -> Result<(), String> {
        let (Some(seq), Some(epoch)) = (self.inputs)() else {
            return Err(
                "no journal sequence or development epoch: nothing is asked (fail closed)".into(),
            );
        };
        let request_id =
            OperationId::generate(&mut OsEntropy(aws_lc_rs::rand::SystemRandom::new()))
                .map_err(|_| "no request ID from the CSPRNG".to_owned())?;
        let unit = FRONTEND_UNIT
            .parse()
            .map_err(|_| "the frontend unit name does not parse".to_owned())?;
        let req = HelperRequest {
            request_id,
            node_id: self.node,
            journal_seq: seq,
            expected_development_epoch: epoch,
            action: HelperAction::UnitControl {
                unit,
                op: UnitOp::Reload,
                // a third-party runtime: no admitted nv-stx release (the helper requires all zero)
                expected_release: ArtifactDigest([0; 32]),
                instance_token: None,
            },
        };
        match hq::submit(&self.queue, &self.results, &req, self.reload_wait) {
            Ok(Some((Outcome::Executed, _, _))) => Ok(()),
            Ok(Some((Outcome::Refused, code, detail))) => Err(format!(
                "the helper refused: {} {detail}",
                code.unwrap_or_default()
            )),
            Ok(None) => Err("no helper result in time".into()),
            Err(e) => Err(format!("the helper queue: {e}")),
        }
    }

    fn read_applied(&self) -> Option<Applied> {
        serde_json::from_slice(&read_bounded(
            &self.dir.join(APPLIED_FILE),
            MAX_APPLIED_BYTES,
        )?)
        .ok()
    }

    fn write_applied(&self, applied: &Applied) -> Result<(), String> {
        let bytes = serde_json::to_vec(applied).map_err(|e| e.to_string())?;
        atomic_write(&self.dir, "applied.json.tmp", APPLIED_FILE, &bytes).map_err(|e| e.to_string())
    }
}

/// What the thread needs (wired in `lifecycle::serve`).
pub(crate) struct Wiring {
    pub(crate) frontend: nv_stx_config::bootstrap::Frontend,
    pub(crate) cluster: Result<ClusterId, String>,
    pub(crate) route: Arc<dyn InternalRoute>,
    pub(crate) storage: Arc<dyn StorageScc>,
    /// `/var/lib/nv-stx/services`.
    pub(crate) services_root: PathBuf,
    pub(crate) runtime_dir: PathBuf,
    pub(crate) node: NodeId,
    pub(crate) inputs: HelperInputs,
    /// The host journal the change records go to.
    pub(crate) journal: Arc<Mutex<Store>>,
    pub(crate) development: DevelopmentNow,
}

/// Starts the `frontend-reconcile` thread: a pass at start, then one every `poll_s`. Nothing starts without a typed
/// binding or the agent's cluster (logged at warn).
pub(crate) fn spawn(w: Wiring) {
    let Some(binding) = Binding::of(&w.frontend) else {
        tracing::warn!("frontend: the [frontend] binding does not parse; no reconciler runs");
        return;
    };
    let cluster = match w.cluster {
        Ok(c) => c,
        Err(reason) => {
            tracing::warn!(f.reason = %reason, "frontend: the agent's cluster is unknown; no reconciler runs");
            return;
        }
    };
    let poll = Duration::from_secs(u64::from(w.frontend.poll_s));
    let mut reconciler = Reconciler::new(
        binding,
        Cp023Source {
            route: w.route,
            storage: w.storage,
            cluster,
        },
        DiskApply {
            dir: w.services_root.join("frontend"),
            fs_root: PathBuf::from("/"),
            queue: w.runtime_dir.join("helper/queue"),
            results: w.runtime_dir.join("helper/results"),
            node: w.node,
            inputs: w.inputs,
            reload_wait: RELOAD_WAIT,
        },
        JournalAudit {
            journal: w.journal,
            node: w.node,
            development: w.development,
        },
    )
    .with_timing(poll, {
        // the backoff's monotonic clock (the XO's M1)
        let origin = std::time::Instant::now();
        Arc::new(move || origin.elapsed())
    });
    let spawned = std::thread::Builder::new()
        .name("frontend-reconcile".to_owned())
        .spawn(move || {
            loop {
                // unchanged polls only count (Reconciler::unchanged); a change is audited by the reconciler
                match reconciler.pass() {
                    Pass::Unchanged => {}
                    p => tracing::debug!(f.pass = ?p, f.unchanged_polls = reconciler.unchanged,
                        "frontend: reconcile pass"),
                }
                std::thread::sleep(poll);
            }
        });
    if let Err(e) = spawned {
        tracing::warn!(f.error = %e, "frontend: the reconcile thread did not start");
    }
}
