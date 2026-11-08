//! Synthetic identities for a scenario run (WP-D1-09 task 2): a tenant, a namespace, a bucket and a user, plus one S3
//! credential, made through the product management API only (PDE §2 L37, §7 L153: no direct database or filesystem
//! edit), with names derived from the run's seed and run id under the fixed prefix [`NAME_PREFIX`].
//!
//! - [`create`] runs the steps in order through a [`MgmtClient`] and records every step. It stops at the first step
//!   that does not succeed. A route the server does not serve (404, or 501 for a planned row) is `Unsupported`
//!   (OQ-D1-03), never faked; what was created before it is still returned so it can be torn down.
//! - [`teardown`] removes, in reverse order and best effort, exactly the IDs [`create`] got back from the server. It
//!   never looks a resource up by name, so a pre-existing tenant or bucket with a colliding name is never touched
//!   (never delete what this run did not write).
//! - A credential minted for the run is kept in memory only ([`RunCredential`], its secret a [`Secret`]): it is
//!   written nowhere, never printed, and revoked at teardown.
//!
//! On main (9 November 2026) no tenant, namespace, bucket, user or S3-credential route is in the route registry
//! (`schemas/openapi/route-registry.v1.json`): API-B04 is `planned` and CP-023 answers no route yet. The HTTPS adapter
//! sends the SEAM-17 §3.20 cluster-authority family paths, so against today's agent the first step answers the
//! concealed 404 and the run is `Unsupported`.

use crate::mgmt::{Endpoint, HttpsClient, Secret, open_private_file, read_secret_file};
use nv_stx_testkit::evidence::Outcome;
use serde_json::{Value, json};
use std::fmt;
use std::future::Future;
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// Every synthetic name starts with this, so a run's identities are recognisable and disposable.
pub const NAME_PREFIX: &str = "scn-";

/// The state file's schema ID (outside the evidence namespaces: it is a driver file, never evidence).
pub const STATE_SCHEMA: &str = "nv-stx-scenarios.identities.state.v1";

/// The bound on one management call. A create that times out may still have happened on the server: it is recorded
/// as failed with its outcome unknown, and a rerun of the same run id and seed replays its `Idempotency-Key`.
pub const STEP_TIMEOUT: Duration = Duration::from_secs(30);

async fn within<T>(f: impl Future<Output = Result<T, MgmtError>>) -> Result<T, MgmtError> {
    tokio::time::timeout(STEP_TIMEOUT, f)
        .await
        .unwrap_or_else(|_| {
            Err(MgmtError::Transport(format!(
                "no answer within {} s (outcome unknown)",
                STEP_TIMEOUT.as_secs()
            )))
        })
}

/// What a step makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// A tenant.
    Tenant,
    /// A namespace in the tenant.
    Namespace,
    /// A bucket in the namespace.
    Bucket,
    /// A user in the tenant.
    User,
    /// An S3 credential of the user, bound to the namespace.
    S3Credential,
}

impl Kind {
    /// The kind's text in reports and the state file.
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Tenant => "tenant",
            Kind::Namespace => "namespace",
            Kind::Bucket => "bucket",
            Kind::User => "user",
            Kind::S3Credential => "s3-credential",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        [
            Kind::Tenant,
            Kind::Namespace,
            Kind::Bucket,
            Kind::User,
            Kind::S3Credential,
        ]
        .into_iter()
        .find(|k| k.as_str() == s)
    }
}

/// The run's synthetic identities: names only, derived from `seed` and `run_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntheticIdentities {
    /// The scenario seed.
    pub seed: u64,
    /// The run id: 1 to 32 of `[a-z0-9-]`, not starting or ending with `-`.
    pub run_id: String,
    /// `scn-<run_id>-<seed as 16 hex>-t`.
    pub tenant: String,
    /// `…-n`.
    pub namespace: String,
    /// `…-b` (at most 55 bytes, a valid S3 bucket name).
    pub bucket: String,
    /// `…-u`.
    pub user: String,
}

/// Checks a run id.
///
/// # Errors
/// Empty, longer than 32 bytes, a byte outside `[a-z0-9-]`, or a leading or trailing `-`.
pub fn check_run_id(run_id: &str) -> Result<(), String> {
    let ok = (1..=32).contains(&run_id.len())
        && run_id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !run_id.starts_with('-')
        && !run_id.ends_with('-');
    if ok {
        Ok(())
    } else {
        Err(format!(
            "run id {run_id:?} must be 1 to 32 of [a-z0-9-], not starting or ending with -"
        ))
    }
}

impl SyntheticIdentities {
    /// The plan for `seed` and `run_id`.
    ///
    /// # Errors
    /// A bad run id ([`check_run_id`]).
    pub fn new(seed: u64, run_id: &str) -> Result<Self, String> {
        check_run_id(run_id)?;
        let base = format!("{NAME_PREFIX}{run_id}-{seed:016x}");
        Ok(SyntheticIdentities {
            seed,
            run_id: run_id.to_owned(),
            tenant: format!("{base}-t"),
            namespace: format!("{base}-n"),
            bucket: format!("{base}-b"),
            user: format!("{base}-u"),
        })
    }

    fn idempotency_key(&self, what: &str) -> String {
        format!("{NAME_PREFIX}{}-{:016x}-{what}", self.run_id, self.seed)
    }
}

/// One resource the server created for this run: the ID it returned, never a name lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Created {
    /// What it is.
    pub kind: Kind,
    /// The server's ID for it.
    pub id: String,
    /// The name it was created with (for reports; never used to find it).
    pub name: String,
    /// The created parents its routes name, outermost first.
    pub parents: Vec<(Kind, String)>,
}

impl Created {
    /// The ID of the parent of `kind`.
    pub fn parent(&self, kind: Kind) -> Option<&str> {
        self.parents
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, id)| id.as_str())
    }
}

/// A step's request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// What to create.
    pub kind: Kind,
    /// Its name (empty for a credential).
    pub name: String,
    /// The created parents its route names, outermost first.
    pub parents: Vec<(Kind, String)>,
    /// The step's `Idempotency-Key` (a retry replays rather than duplicates).
    pub idempotency_key: String,
}

impl Step {
    fn parent(&self, kind: Kind) -> Option<&str> {
        self.parents
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, id)| id.as_str())
    }
}

/// What a create returned.
pub struct Minted {
    /// The server's ID.
    pub id: String,
    /// A credential's access key ID (an identifier, still never printed or stored here).
    pub access_key_id: Option<String>,
    /// A credential's secret, returned once.
    pub secret: Option<Secret>,
}

impl fmt::Debug for Minted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Minted")
            .field("id", &self.id)
            .field("secret", &self.secret)
            .finish_non_exhaustive()
    }
}

/// What a removal found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Removed {
    /// Deleted (or revoked).
    Removed,
    /// Already gone (404): nothing left to remove.
    Absent,
}

/// Why a management call did not succeed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MgmtError {
    /// The server does not serve the route (404 on a create, 501 `unsupported_feature`).
    Unsupported {
        /// `METHOD path`.
        route: String,
        /// The status.
        status: u16,
    },
    /// The server refused (another status).
    Refused {
        /// `METHOD path`.
        route: String,
        /// The status.
        status: u16,
        /// The problem document's `code`, when it had one.
        code: Option<String>,
    },
    /// The server could not be reached, or did not answer in HTTP.
    Transport(String),
    /// A 2xx answer this driver could not use (no ID, a malformed ID).
    Malformed(String),
}

impl fmt::Display for MgmtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MgmtError::Unsupported { route, status } => {
                write!(f, "unsupported: {route} answered {status}")
            }
            MgmtError::Refused {
                route,
                status,
                code,
            } => write!(
                f,
                "{route} answered {status}{}",
                code.as_deref().map(|c| format!(" {c}")).unwrap_or_default()
            ),
            MgmtError::Transport(e) => write!(f, "transport: {e}"),
            MgmtError::Malformed(e) => write!(f, "malformed answer: {e}"),
        }
    }
}

/// The management API, as the identity steps need it.
pub trait MgmtClient: Send + Sync {
    /// Creates what `step` names.
    fn create(&self, step: &Step) -> impl Future<Output = Result<Minted, MgmtError>> + Send;
    /// Removes `created` (a credential is revoked).
    fn remove(
        &self,
        created: &Created,
        idempotency_key: &str,
    ) -> impl Future<Output = Result<Removed, MgmtError>> + Send;
}

impl<C: MgmtClient> MgmtClient for Arc<C> {
    fn create(&self, step: &Step) -> impl Future<Output = Result<Minted, MgmtError>> + Send {
        (**self).create(step)
    }
    fn remove(
        &self,
        created: &Created,
        idempotency_key: &str,
    ) -> impl Future<Output = Result<Removed, MgmtError>> + Send {
        (**self).remove(created, idempotency_key)
    }
}

/// A credential minted for this run. Memory only: no `Display`, no serialisation, `Debug` redacted.
pub struct RunCredential {
    /// The credential's ID.
    pub credential_id: String,
    /// Its access key ID, when the server returned one.
    pub access_key_id: Option<String>,
    /// Its secret.
    pub secret: Secret,
}

impl fmt::Debug for RunCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunCredential")
            .field("credential_id", &self.credential_id)
            .field("secret", &self.secret)
            .finish_non_exhaustive()
    }
}

/// One recorded step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepRecord {
    /// `create` or `remove`.
    pub action: &'static str,
    /// The kind.
    pub kind: Kind,
    /// The name (create) or the name it was created with (remove).
    pub name: String,
    /// The server's ID, when known.
    pub id: Option<String>,
    /// What happened.
    pub result: StepResult,
}

/// A step's result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepResult {
    /// Created, removed or revoked.
    Done,
    /// A removal found it already gone.
    Absent,
    /// The route is not served (OQ-D1-03).
    Unsupported(String),
    /// Anything else; the reason never holds a secret.
    Failed(String),
}

/// What [`create`] did.
#[derive(Debug)]
pub struct CreateReport {
    /// What the server created, in creation order (teardown input).
    pub created: Vec<Created>,
    /// The credentials minted, memory only.
    pub credentials: Vec<RunCredential>,
    /// Every step attempted.
    pub steps: Vec<StepRecord>,
}

impl CreateReport {
    /// `Pass` when every step was done, `Unsupported` when a route is not served, `HarnessFailure` otherwise (the run's
    /// identities could not be set up: NO DATA weight).
    pub fn outcome(&self) -> Outcome {
        match self.steps.last().map(|s| &s.result) {
            Some(StepResult::Done) if self.steps.len() == 5 => Outcome::Pass,
            Some(StepResult::Unsupported(_)) => Outcome::Unsupported,
            _ => Outcome::HarnessFailure,
        }
    }
}

/// A server ID usable as one path segment: 1 to 128 of `[A-Za-z0-9._-]`, not `.` or `..`.
pub fn is_server_id(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && s != "."
        && s != ".."
}

/// Creates the plan's identities in order: tenant, namespace, bucket, user, S3 credential. After each creation
/// `checkpoint` gets the created list so far (the CLI writes its state file there, so a crash never loses an ID); a
/// failing checkpoint stops the run before the next step.
pub async fn create<C: MgmtClient>(
    plan: &SyntheticIdentities,
    client: &C,
    checkpoint: &mut (dyn FnMut(&[Created]) -> Result<(), String> + Send),
) -> CreateReport {
    let mut r = CreateReport {
        created: Vec::new(),
        credentials: Vec::new(),
        steps: Vec::new(),
    };
    let mut tenant = None;
    let mut namespace = None;
    let mut user = None;
    for kind in [
        Kind::Tenant,
        Kind::Namespace,
        Kind::Bucket,
        Kind::User,
        Kind::S3Credential,
    ] {
        let (name, parents): (&str, Vec<(Kind, String)>) = match (kind, &tenant, &namespace, &user)
        {
            (Kind::Tenant, _, _, _) => (plan.tenant.as_str(), Vec::new()),
            (Kind::Namespace, Some(t), _, _) => (
                plan.namespace.as_str(),
                vec![(Kind::Tenant, String::clone(t))],
            ),
            (Kind::Bucket, Some(t), Some(n), _) => (
                plan.bucket.as_str(),
                vec![
                    (Kind::Tenant, String::clone(t)),
                    (Kind::Namespace, String::clone(n)),
                ],
            ),
            (Kind::User, Some(t), _, _) => {
                (plan.user.as_str(), vec![(Kind::Tenant, String::clone(t))])
            }
            (Kind::S3Credential, Some(t), Some(n), Some(u)) => (
                "",
                vec![
                    (Kind::Tenant, String::clone(t)),
                    (Kind::Namespace, String::clone(n)),
                    (Kind::User, String::clone(u)),
                ],
            ),
            _ => break,
        };
        let step = Step {
            kind,
            name: name.to_owned(),
            parents,
            idempotency_key: plan.idempotency_key(kind.as_str()),
        };
        let mut rec = StepRecord {
            action: "create",
            kind,
            name: step.name.clone(),
            id: None,
            result: StepResult::Done,
        };
        match within(client.create(&step)).await {
            Err(MgmtError::Unsupported { route, status }) => {
                rec.result = StepResult::Unsupported(format!("{route} answered {status}"));
            }
            Err(e) => rec.result = StepResult::Failed(e.to_string()),
            Ok(m) if !is_server_id(&m.id) => {
                // created, but with an ID this driver cannot address: say so, never guess it by name
                rec.result = StepResult::Failed(
                    "the server returned an ID that is not one path segment; it cannot be torn down".into(),
                );
            }
            Ok(m) => {
                rec.id = Some(m.id.clone());
                match kind {
                    Kind::Tenant => tenant = Some(m.id.clone()),
                    Kind::Namespace => namespace = Some(m.id.clone()),
                    Kind::User => user = Some(m.id.clone()),
                    Kind::Bucket | Kind::S3Credential => {}
                }
                r.created.push(Created {
                    kind,
                    id: m.id.clone(),
                    name: step.name.clone(),
                    parents: step.parents.clone(),
                });
                if kind == Kind::S3Credential {
                    match m.secret {
                        Some(secret) => r.credentials.push(RunCredential {
                            credential_id: m.id,
                            access_key_id: m.access_key_id,
                            secret,
                        }),
                        // a replay withholds the secret (SEAM-14 §3.7): the credential is useless, revoke it
                        None => {
                            rec.result = StepResult::Failed(
                                "the credential answer carried no secret (a replay?); it is revoked at teardown"
                                    .into(),
                            );
                        }
                    }
                }
                if let Err(e) = checkpoint(&r.created) {
                    rec.result =
                        StepResult::Failed(format!("created, but the state was not saved: {e}"));
                }
            }
        }
        let stop = rec.result != StepResult::Done;
        r.steps.push(rec);
        if stop {
            break;
        }
    }
    r
}

/// What [`teardown`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeardownReport {
    /// Every removal attempted, in reverse creation order.
    pub steps: Vec<StepRecord>,
    /// What is still there (the removals that failed), in creation order.
    pub remaining: Vec<Created>,
}

/// Removes exactly `created`, newest first, best effort: a failure is recorded and the rest still run. An already
/// absent resource counts as removed.
pub async fn teardown<C: MgmtClient>(
    plan: &SyntheticIdentities,
    created: &[Created],
    client: &C,
) -> TeardownReport {
    let mut steps = Vec::new();
    let mut remaining = Vec::new();
    for (i, c) in created.iter().enumerate().rev() {
        let key = plan.idempotency_key(&format!("rm-{i}"));
        let result = match within(client.remove(c, &key)).await {
            Ok(Removed::Removed) => StepResult::Done,
            Ok(Removed::Absent) => StepResult::Absent,
            Err(MgmtError::Unsupported { route, status }) => {
                remaining.push(c.clone());
                StepResult::Unsupported(format!("{route} answered {status}"))
            }
            Err(e) => {
                remaining.push(c.clone());
                StepResult::Failed(e.to_string())
            }
        };
        steps.push(StepRecord {
            action: "remove",
            kind: c.kind,
            name: c.name.clone(),
            id: Some(c.id.clone()),
            result,
        });
    }
    remaining.reverse();
    TeardownReport { steps, remaining }
}

// ---------------------------------------------------------------------------------------------------------------------
// The HTTPS adapter: the SEAM-17 §3.20 family paths (ADMIN §4 L141-L147, §9.2 L282), none of them registered on main.

/// The route a create sends: method, path and JSON body.
///
/// # Errors
/// A step without the parent its route needs.
pub fn create_route(step: &Step) -> Result<(&'static str, String, Value), MgmtError> {
    let need = |k: Kind| {
        step.parent(k).map(str::to_owned).ok_or_else(|| {
            MgmtError::Malformed(format!(
                "{} step without its {}",
                step.kind.as_str(),
                k.as_str()
            ))
        })
    };
    Ok(match step.kind {
        Kind::Tenant => ("POST", "/v1/tenants".into(), json!({"name": step.name})),
        Kind::Namespace => (
            "POST",
            format!("/v1/tenants/{}/namespaces", need(Kind::Tenant)?),
            json!({"name": step.name}),
        ),
        Kind::Bucket => (
            "POST",
            format!("/v1/namespaces/{}/buckets", need(Kind::Namespace)?),
            json!({"name": step.name}),
        ),
        Kind::User => (
            "POST",
            format!("/v1/tenants/{}/users", need(Kind::Tenant)?),
            json!({"name": step.name}),
        ),
        Kind::S3Credential => (
            "POST",
            format!(
                "/v1/tenants/{}/users/{}/s3-credentials",
                need(Kind::Tenant)?,
                need(Kind::User)?
            ),
            json!({"namespace_id": need(Kind::Namespace)?}),
        ),
    })
}

/// The route a removal sends: method and path (a credential is revoked, everything else deleted).
///
/// # Errors
/// A created entry without the parent its route needs.
pub fn remove_route(c: &Created) -> Result<(&'static str, String), MgmtError> {
    let need = |k: Kind| {
        c.parent(k).map(str::to_owned).ok_or_else(|| {
            MgmtError::Malformed(format!("{} without its {}", c.kind.as_str(), k.as_str()))
        })
    };
    Ok(match c.kind {
        Kind::Tenant => ("DELETE", format!("/v1/tenants/{}", c.id)),
        Kind::Namespace => ("DELETE", format!("/v1/namespaces/{}", c.id)),
        Kind::Bucket => (
            "DELETE",
            format!("/v1/namespaces/{}/buckets/{}", need(Kind::Namespace)?, c.id),
        ),
        Kind::User => (
            "DELETE",
            format!("/v1/tenants/{}/users/{}", need(Kind::Tenant)?, c.id),
        ),
        Kind::S3Credential => (
            "POST",
            format!(
                "/v1/tenants/{}/users/{}/s3-credentials/{}/revoke",
                need(Kind::Tenant)?,
                need(Kind::User)?,
                c.id
            ),
        ),
    })
}

fn problem_code(body: &[u8]) -> Option<String> {
    serde_json::from_slice::<Value>(body)
        .ok()?
        .get("code")?
        .as_str()
        .map(str::to_owned)
}

/// Maps a create's answer: 2xx with the SEAM-17 §3.4 `id` (and, for a credential, `access_key_id` and the once-only
/// `secret`, SEAM-14 §3.7) is the result; 404 (the concealed not-found of an unrouted path) and 501 (a planned row)
/// are `Unsupported`; anything else is `Refused`.
pub fn map_create(route: &str, status: u16, body: &[u8]) -> Result<Minted, MgmtError> {
    match status {
        200..=299 => {
            let v: Value = serde_json::from_slice(body).map_err(|e| {
                MgmtError::Malformed(format!("{route}: the 2xx body is not JSON: {e}"))
            })?;
            let id = v
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| MgmtError::Malformed(format!("{route}: the 2xx body has no id")))?
                .to_owned();
            let secret = match v.get("secret") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => Some(
                    Secret::new(s.clone())
                        .map_err(|e| MgmtError::Malformed(format!("{route}: secret: {e}")))?,
                ),
                Some(_) => {
                    return Err(MgmtError::Malformed(format!(
                        "{route}: secret is not a string"
                    )));
                }
            };
            Ok(Minted {
                id,
                access_key_id: v
                    .get("access_key_id")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                secret,
            })
        }
        404 | 501 => Err(MgmtError::Unsupported {
            route: route.to_owned(),
            status,
        }),
        _ => Err(MgmtError::Refused {
            route: route.to_owned(),
            status,
            code: problem_code(body),
        }),
    }
}

/// Maps a removal's answer: 2xx removed, 404 already absent, 501 `Unsupported`, anything else `Refused`.
pub fn map_remove(route: &str, status: u16, body: &[u8]) -> Result<Removed, MgmtError> {
    match status {
        200..=299 => Ok(Removed::Removed),
        404 => Ok(Removed::Absent),
        501 => Err(MgmtError::Unsupported {
            route: route.to_owned(),
            status,
        }),
        _ => Err(MgmtError::Refused {
            route: route.to_owned(),
            status,
            code: problem_code(body),
        }),
    }
}

impl MgmtClient for HttpsClient {
    async fn create(&self, step: &Step) -> Result<Minted, MgmtError> {
        let (method, path, body) = create_route(step)?;
        let route = format!("{method} {path}");
        let body = serde_json::to_vec(&body).map_err(|e| MgmtError::Malformed(e.to_string()))?;
        let r = self
            .send(method, &path, Some(&body), Some(&step.idempotency_key))
            .await
            .map_err(MgmtError::Transport)?;
        map_create(&route, r.status, &r.body)
    }

    async fn remove(&self, created: &Created, idempotency_key: &str) -> Result<Removed, MgmtError> {
        let (method, path) = remove_route(created)?;
        let route = format!("{method} {path}");
        let body = (method == "POST").then_some(&b"{}"[..]);
        let r = self
            .send(method, &path, body, Some(idempotency_key))
            .await
            .map_err(MgmtError::Transport)?;
        map_remove(&route, r.status, &r.body)
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The state file: the created IDs only (never a token, secret or access key ID), 0600, replaced atomically.

/// The state file's JSON for a run.
pub fn state_json(plan: &SyntheticIdentities, mgmt: &Endpoint, created: &[Created]) -> Value {
    json!({
        "schema": STATE_SCHEMA,
        "run_id": plan.run_id,
        "seed": plan.seed.to_string(),
        "mgmt": mgmt.url(),
        "created": created.iter().map(|c| json!({
            "kind": c.kind.as_str(),
            "id": c.id,
            "name": c.name,
            "parents": c.parents.iter().map(|(k, id)| json!([k.as_str(), id])).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
    })
}

/// Writes `v` to `path` with mode 0600: a fresh `<path>.tmp` (create-new, 0600), synced, then renamed over `path`.
///
/// # Errors
/// Any I/O failure.
pub fn write_state(path: &Path, v: &Value) -> Result<(), String> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", tmp.display())),
    }
    let bytes = serde_json::to_vec_pretty(v).map_err(|e| e.to_string())?;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    f.write_all(&bytes)
        .and_then(|()| f.write_all(b"\n"))
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}

/// Reads a state file (0600, [`open_private_file`]) back and checks it names this run and this endpoint.
///
/// # Errors
/// A refused file, bad JSON, another schema, run, seed or endpoint, or a malformed entry.
pub fn read_state(
    path: &Path,
    plan: &SyntheticIdentities,
    mgmt: &Endpoint,
) -> Result<Vec<Created>, String> {
    let f = open_private_file(path, 1 << 20)?;
    let mut text = String::new();
    f.take(1 << 20)
        .read_to_string(&mut text)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    let field = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or_default();
    if field("schema") != STATE_SCHEMA {
        return Err(format!("{}: not a {STATE_SCHEMA} file", path.display()));
    }
    if field("run_id") != plan.run_id || field("seed") != plan.seed.to_string() {
        return Err(format!(
            "{}: written for another run id or seed",
            path.display()
        ));
    }
    if field("mgmt") != mgmt.url() {
        return Err(format!(
            "{}: written for another endpoint ({})",
            path.display(),
            field("mgmt")
        ));
    }
    let bad = || format!("{}: malformed created entry", path.display());
    let mut out = Vec::new();
    for e in v.get("created").and_then(Value::as_array).ok_or_else(bad)? {
        let kind = e
            .get("kind")
            .and_then(Value::as_str)
            .and_then(Kind::parse)
            .ok_or_else(bad)?;
        let id = e
            .get("id")
            .and_then(Value::as_str)
            .filter(|i| is_server_id(i))
            .ok_or_else(bad)?;
        let name = e.get("name").and_then(Value::as_str).ok_or_else(bad)?;
        let mut parents = Vec::new();
        for p in e.get("parents").and_then(Value::as_array).ok_or_else(bad)? {
            let pk = p
                .get(0)
                .and_then(Value::as_str)
                .and_then(Kind::parse)
                .ok_or_else(bad)?;
            let pid = p
                .get(1)
                .and_then(Value::as_str)
                .filter(|i| is_server_id(i))
                .ok_or_else(bad)?;
            parents.push((pk, pid.to_owned()));
        }
        out.push(Created {
            kind,
            id: id.to_owned(),
            name: name.to_owned(),
            parents,
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------------------------------
// `identities plan|create|teardown`

fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
}

fn write_steps(out: &mut dyn Write, steps: &[StepRecord]) -> std::io::Result<()> {
    for s in steps {
        let id = s.id.as_deref().unwrap_or("-");
        let name = if s.name.is_empty() { "-" } else { &s.name };
        match &s.result {
            StepResult::Done => {
                writeln!(out, "{} {} {id} {name}: done", s.action, s.kind.as_str())?
            }
            StepResult::Absent => writeln!(
                out,
                "{} {} {id} {name}: already absent",
                s.action,
                s.kind.as_str()
            )?,
            StepResult::Unsupported(r) => {
                writeln!(
                    out,
                    "{} {} {id} {name}: Unsupported ({r})",
                    s.action,
                    s.kind.as_str()
                )?;
            }
            StepResult::Failed(r) => writeln!(
                out,
                "{} {} {id} {name}: failed ({r})",
                s.action,
                s.kind.as_str()
            )?,
        }
    }
    Ok(())
}

/// `identities plan|create|teardown` (`args` after `identities`).
///
/// - `plan --seed <n> --run-id <id>` prints the names.
/// - `create --mgmt <url> --ca <pem> --token-file <0600 file> --seed <n> --run-id <id> --state <file>` creates them,
///   writes the created IDs to the new 0600 state file after each creation (an existing file is refused), and prints
///   every step. Exit 0 when all were created, 3 when a route is `Unsupported`, 1 for any other failure.
/// - `teardown` with the same flags removes exactly the IDs in the state file; the file is deleted when nothing is
///   left and rewritten with what is left otherwise (exit 1).
///
/// A usage error, a token file wider than 0600 or a bad endpoint is exit 2 before any connection. `connect` builds
/// the client from the endpoint, the CA file and the token; the token is never on argv, in output or in the state
/// file.
pub fn cli<C, F>(args: &[String], out: &mut dyn Write, err: &mut dyn Write, connect: F) -> u8
where
    C: MgmtClient,
    F: FnOnce(&Endpoint, &Path, Secret) -> Result<C, String>,
{
    let fail = |err: &mut dyn Write, m: String| {
        let _ = writeln!(err, "nv-stx-scenarios: {m}");
        2
    };
    let usage = "usage: nv-stx-scenarios identities plan --seed <n> --run-id <id>\n       \
                 nv-stx-scenarios identities create|teardown --mgmt <https-url> --ca <pem> --token-file <0600 file> \
                 --seed <n> --run-id <id> --state <file>";
    let verb = args.first().map(String::as_str);
    let (Some(seed), Some(run_id)) = (flag(args, "--seed"), flag(args, "--run-id")) else {
        return fail(err, usage.into());
    };
    let Ok(seed) = seed.parse::<u64>() else {
        return fail(err, format!("--seed {seed:?} is not a decimal u64"));
    };
    let plan = match SyntheticIdentities::new(seed, run_id) {
        Ok(p) => p,
        Err(e) => return fail(err, e),
    };
    if verb == Some("plan") {
        let _ = writeln!(
            out,
            "tenant {}\nnamespace {}\nbucket {}\nuser {}",
            plan.tenant, plan.namespace, plan.bucket, plan.user
        );
        return 0;
    }
    if verb != Some("create") && verb != Some("teardown") {
        return fail(err, usage.into());
    }
    let (Some(mgmt), Some(ca), Some(token_file), Some(state)) = (
        flag(args, "--mgmt"),
        flag(args, "--ca"),
        flag(args, "--token-file"),
        flag(args, "--state"),
    ) else {
        return fail(err, usage.into());
    };
    let endpoint = match Endpoint::parse(mgmt) {
        Ok(e) => e,
        Err(e) => return fail(err, e),
    };
    // the token first: a token file wider than 0600 is refused before anything else happens
    let token = match read_secret_file(Path::new(token_file)) {
        Ok(t) => t,
        Err(e) => return fail(err, e),
    };
    let state = Path::new(state);
    let created = if verb == Some("create") {
        if std::fs::symlink_metadata(state).is_ok() {
            return fail(
                err,
                format!(
                    "{}: exists; a state file is never overwritten",
                    state.display()
                ),
            );
        }
        None
    } else {
        match read_state(state, &plan, &endpoint) {
            Ok(c) => Some(c),
            Err(e) => return fail(err, e),
        }
    };
    let client = match connect(&endpoint, Path::new(ca), token) {
        Ok(c) => c,
        Err(e) => return fail(err, e),
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return fail(err, format!("runtime: {e}")),
    };
    match created {
        None => {
            let mut save = |c: &[Created]| write_state(state, &state_json(&plan, &endpoint, c));
            let r = rt.block_on(create(&plan, &client, &mut save));
            let _ = write_steps(out, &r.steps);
            for c in &r.created {
                let _ = writeln!(out, "created {} {}", c.kind.as_str(), c.id);
            }
            if !r.credentials.is_empty() {
                let _ = writeln!(
                    out,
                    "{} credential(s) minted: held in this process's memory only, never written; revoked at teardown",
                    r.credentials.len()
                );
            }
            let outcome = r.outcome();
            let _ = writeln!(out, "outcome: {outcome:?}");
            if !r.created.is_empty() {
                let _ = writeln!(out, "state: {}", state.display());
            }
            match outcome {
                Outcome::Pass => 0,
                Outcome::Unsupported => 3,
                _ => 1,
            }
        }
        Some(created) => {
            let r = rt.block_on(teardown(&plan, &created, &client));
            let _ = write_steps(out, &r.steps);
            if r.remaining.is_empty() {
                if let Err(e) = std::fs::remove_file(state) {
                    let _ = writeln!(err, "nv-stx-scenarios: {}: {e}", state.display());
                    return 1;
                }
                let _ = writeln!(out, "teardown: everything this run created is gone");
                0
            } else {
                if let Err(e) = write_state(state, &state_json(&plan, &endpoint, &r.remaining)) {
                    let _ = writeln!(err, "nv-stx-scenarios: {e}");
                }
                let _ = writeln!(
                    out,
                    "teardown: {} left (kept in {})",
                    r.remaining.len(),
                    state.display()
                );
                1
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Mutex;

    const TOKEN: &str = "nvx1a_SESSIONTOKENMUSTNEVERLEAK0123";
    const MINTED: &str = "S3SECRETMUSTNEVERLEAKabcdefghij0123456789";

    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    /// One stored resource of the double: kind, name and parent ID.
    type Entry = (Kind, String, Option<String>);

    /// An in-process management double: a store of entries by ID, names unique per (kind, parent).
    #[derive(Default)]
    struct Double {
        store: Mutex<BTreeMap<String, Entry>>,
        next: Mutex<u32>,
        missing: Vec<Kind>,
        removed: Mutex<Vec<String>>,
        tokens: Mutex<Vec<String>>,
    }

    impl Double {
        fn with(pre: &[(&str, Kind, &str, Option<&str>)]) -> Self {
            let d = Double::default();
            for (id, k, n, p) in pre {
                d.store
                    .lock()
                    .unwrap()
                    .insert((*id).into(), (*k, (*n).into(), p.map(str::to_owned)));
            }
            d
        }
        fn ids(&self) -> Vec<String> {
            self.store.lock().unwrap().keys().cloned().collect()
        }
    }

    fn scope(kind: Kind, parents: &[(Kind, String)]) -> Option<String> {
        let want = match kind {
            Kind::Tenant => return None,
            Kind::Namespace | Kind::User => Kind::Tenant,
            Kind::Bucket => Kind::Namespace,
            Kind::S3Credential => Kind::User,
        };
        parents
            .iter()
            .find(|(k, _)| *k == want)
            .map(|(_, i)| i.clone())
    }

    impl MgmtClient for Double {
        fn create(&self, step: &Step) -> impl Future<Output = Result<Minted, MgmtError>> + Send {
            let r = (|| {
                let route = create_route(step)?;
                let route = format!("{} {}", route.0, route.1);
                if self.missing.contains(&step.kind) {
                    return map_create(&route, 404, br#"{"code":"not_found"}"#);
                }
                let parent = scope(step.kind, &step.parents);
                let mut s = self.store.lock().unwrap();
                let clash = step.kind != Kind::S3Credential
                    && s.values()
                        .any(|(k, n, p)| *k == step.kind && *n == step.name && *p == parent);
                if clash {
                    return map_create(&route, 409, br#"{"code":"conflict"}"#);
                }
                let mut n = self.next.lock().unwrap();
                *n += 1;
                let id = format!("{}_{:04}", &step.kind.as_str()[..2], *n);
                s.insert(id.clone(), (step.kind, step.name.clone(), parent));
                let body = if step.kind == Kind::S3Credential {
                    json!({"id": id, "access_key_id": "NXAAAAAAAAAAAAAAAAAA", "secret": MINTED})
                } else {
                    json!({"id": id})
                };
                map_create(&route, 201, body.to_string().as_bytes())
            })();
            async move { r }
        }

        fn remove(
            &self,
            created: &Created,
            _key: &str,
        ) -> impl Future<Output = Result<Removed, MgmtError>> + Send {
            let r = (|| {
                let (m, p) = remove_route(created)?;
                let route = format!("{m} {p}");
                if self.store.lock().unwrap().remove(&created.id).is_none() {
                    return map_remove(&route, 404, b"{}");
                }
                self.removed.lock().unwrap().push(created.id.clone());
                map_remove(&route, 204, b"")
            })();
            async move { r }
        }
    }

    fn plan() -> SyntheticIdentities {
        SyntheticIdentities::new(42, "r1").unwrap()
    }

    fn create_on(d: &Double) -> CreateReport {
        rt().block_on(create(&plan(), d, &mut |_: &[Created]| Ok(())))
    }

    #[test]
    fn names_are_prefixed_deterministic_and_bucket_valid() {
        let p = plan();
        assert_eq!(p.tenant, "scn-r1-000000000000002a-t");
        assert_eq!(p, SyntheticIdentities::new(42, "r1").unwrap());
        assert_ne!(p.bucket, SyntheticIdentities::new(43, "r1").unwrap().bucket);
        assert_ne!(p.bucket, SyntheticIdentities::new(42, "r2").unwrap().bucket);
        let long = SyntheticIdentities::new(u64::MAX, &"a".repeat(32)).unwrap();
        for n in [&long.tenant, &long.namespace, &long.bucket, &long.user] {
            assert!(n.starts_with(NAME_PREFIX));
            assert!((3..=63).contains(&n.len()), "{n}");
            assert!(
                n.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            );
        }
        for bad in ["", "-a", "a-", "A", "a_b", &"a".repeat(33), "a/b"] {
            assert!(
                SyntheticIdentities::new(1, bad).is_err(),
                "{bad:?} accepted"
            );
        }
    }

    // Allow: on a clean double every step is created, and teardown removes exactly the created IDs, newest first.
    #[test]
    fn create_then_teardown_removes_exactly_the_created_ids() {
        let d = Double::with(&[("te_pre", Kind::Tenant, "someone-else", None)]);
        let r = create_on(&d);
        assert_eq!(r.outcome(), Outcome::Pass);
        let kinds: Vec<Kind> = r.created.iter().map(|c| c.kind).collect();
        assert_eq!(
            kinds,
            [
                Kind::Tenant,
                Kind::Namespace,
                Kind::Bucket,
                Kind::User,
                Kind::S3Credential
            ]
        );
        assert_eq!(r.credentials.len(), 1);
        assert_eq!(r.credentials[0].secret.expose(), MINTED);
        assert!(!format!("{r:?}").contains(MINTED));
        let ids: Vec<String> = r.created.iter().map(|c| c.id.clone()).collect();
        let t = rt().block_on(teardown(&plan(), &r.created, &d));
        assert!(t.remaining.is_empty());
        let mut rev = ids.clone();
        rev.reverse();
        assert_eq!(*d.removed.lock().unwrap(), rev);
        // the credential is revoked first, through its revoke route
        assert_eq!(t.steps[0].kind, Kind::S3Credential);
        assert_eq!(d.ids(), ["te_pre"]);
    }

    // Deny: a pre-existing tenant with the plan's own name is never removed: create stops at the conflict, nothing
    // is tracked, and teardown sends nothing.
    #[test]
    fn teardown_never_removes_a_preexisting_tenant_with_a_colliding_name() {
        let p = plan();
        let d = Double::with(&[("te_pre", Kind::Tenant, &p.tenant, None)]);
        let r = create_on(&d);
        assert_eq!(r.outcome(), Outcome::HarnessFailure);
        assert!(r.created.is_empty());
        assert!(matches!(&r.steps[0].result, StepResult::Failed(m) if m.contains("409")));
        let t = rt().block_on(teardown(&p, &r.created, &d));
        assert!(t.steps.is_empty());
        assert!(d.removed.lock().unwrap().is_empty());
        assert_eq!(d.ids(), ["te_pre"]);
    }

    // Deny: a pre-existing bucket with the plan's bucket name (in the namespace the run created) is never removed;
    // only the tenant and namespace this run made are.
    #[test]
    fn teardown_never_removes_a_preexisting_bucket_with_a_colliding_name() {
        let p = plan();
        // the double numbers IDs from 1: the run's tenant is te_0001 and its namespace na_0002
        let d = Double::with(&[("bu_pre", Kind::Bucket, &p.bucket, Some("na_0002"))]);
        let r = create_on(&d);
        assert_eq!(r.outcome(), Outcome::HarnessFailure);
        let ids: Vec<&str> = r.created.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, ["te_0001", "na_0002"]);
        let t = rt().block_on(teardown(&p, &r.created, &d));
        assert!(t.remaining.is_empty());
        assert_eq!(*d.removed.lock().unwrap(), ["na_0002", "te_0001"]);
        assert_eq!(d.ids(), ["bu_pre"]);
    }

    #[test]
    fn a_404_route_is_unsupported_and_what_was_created_is_torn_down() {
        let d = Double {
            missing: vec![Kind::Namespace],
            ..Default::default()
        };
        let r = create_on(&d);
        assert_eq!(r.outcome(), Outcome::Unsupported);
        assert_eq!(r.created.len(), 1);
        assert!(
            matches!(&r.steps[1].result, StepResult::Unsupported(m) if m.contains("POST /v1/tenants/te_0001/namespaces answered 404")),
            "{:?}",
            r.steps
        );
        let t = rt().block_on(teardown(&plan(), &r.created, &d));
        assert!(t.remaining.is_empty());
        assert!(d.ids().is_empty());
        // the very first route missing: nothing created, nothing to tear down
        let d = Double {
            missing: vec![Kind::Tenant],
            ..Default::default()
        };
        let r = create_on(&d);
        assert_eq!(r.outcome(), Outcome::Unsupported);
        assert!(r.created.is_empty());
    }

    #[test]
    fn answers_map_to_results() {
        let r = "POST /v1/tenants";
        assert_eq!(map_create(r, 201, br#"{"id":"te_1"}"#).unwrap().id, "te_1");
        assert!(matches!(
            map_create(r, 404, b""),
            Err(MgmtError::Unsupported { status: 404, .. })
        ));
        assert!(matches!(
            map_create(r, 501, b""),
            Err(MgmtError::Unsupported { status: 501, .. })
        ));
        assert!(matches!(
            map_create(r, 409, br#"{"code":"conflict"}"#),
            Err(MgmtError::Refused { status: 409, code: Some(c), .. }) if c == "conflict"
        ));
        assert!(matches!(
            map_create(r, 201, b"{}"),
            Err(MgmtError::Malformed(_))
        ));
        assert!(matches!(
            map_create(r, 201, br#"{"id":"x","secret":7}"#),
            Err(MgmtError::Malformed(_))
        ));
        let m = map_create(r, 201, br#"{"id":"sx_1","secret":null}"#).unwrap();
        assert!(m.secret.is_none());
        assert_eq!(map_remove(r, 204, b""), Ok(Removed::Removed));
        assert_eq!(map_remove(r, 404, b""), Ok(Removed::Absent));
        assert!(matches!(
            map_remove(r, 501, b""),
            Err(MgmtError::Unsupported { .. })
        ));
        assert!(matches!(
            map_remove(r, 403, b""),
            Err(MgmtError::Refused { .. })
        ));
        assert!(
            !is_server_id("../x")
                && !is_server_id("..")
                && !is_server_id("a b")
                && is_server_id("te_01")
        );
    }

    #[test]
    fn a_credential_without_its_secret_fails_and_is_still_torn_down() {
        struct NoSecret(Double);
        impl MgmtClient for NoSecret {
            fn create(
                &self,
                step: &Step,
            ) -> impl Future<Output = Result<Minted, MgmtError>> + Send {
                let f = self.0.create(step);
                async move {
                    let mut m = f.await?;
                    m.secret = None;
                    Ok(m)
                }
            }
            fn remove(
                &self,
                c: &Created,
                k: &str,
            ) -> impl Future<Output = Result<Removed, MgmtError>> + Send {
                self.0.remove(c, k)
            }
        }
        let d = NoSecret(Double::default());
        let r = rt().block_on(create(&plan(), &d, &mut |_: &[Created]| Ok(())));
        assert_eq!(r.outcome(), Outcome::HarnessFailure);
        assert_eq!(r.created.len(), 5);
        assert!(r.credentials.is_empty());
        rt().block_on(teardown(&plan(), &r.created, &d));
        assert!(d.0.ids().is_empty());
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nvstx-scn-id-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn token_file(dir: &Path, mode: u32) -> PathBuf {
        let p = dir.join("token");
        std::fs::write(&p, format!("{TOKEN}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    fn args(verb: &str, tok: &Path, state: &Path) -> Vec<String> {
        [
            verb,
            "--mgmt",
            "https://192.168.98.2:7445",
            "--ca",
            "/nonexistent/ca.pem",
            "--token-file",
            tok.to_str().unwrap(),
            "--seed",
            "42",
            "--run-id",
            "r1",
            "--state",
            state.to_str().unwrap(),
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
    }

    // Allow, end to end: a 0600 token file works, create writes a 0600 state file of IDs, teardown takes them back;
    // the token and the minted secret appear in no output and in no state file.
    #[test]
    fn the_cli_creates_and_tears_down_and_never_shows_the_token_or_minted_secret() {
        let dir = scratch("cli-ok");
        let tok = token_file(&dir, 0o600);
        let state = dir.join("state.json");
        let d = Arc::new(Double::default());
        let (mut o, mut e) = (Vec::new(), Vec::new());
        let code = cli(
            &args("create", &tok, &state),
            &mut o,
            &mut e,
            |ep, _ca, t| {
                assert_eq!(ep.authority(), "192.168.98.2:7445");
                d.tokens.lock().unwrap().push(t.expose().to_owned());
                Ok(d.clone())
            },
        );
        assert_eq!(code, 0, "{}", String::from_utf8_lossy(&e));
        assert_eq!(*d.tokens.lock().unwrap(), [TOKEN]);
        let st = std::fs::read(&state).unwrap();
        assert_eq!(
            std::fs::metadata(&state).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let text = String::from_utf8_lossy(&o).into_owned();
        assert!(text.contains("created tenant te_0001"), "{text}");
        for (what, bytes) in [("stdout", &o), ("stderr", &e), ("state", &st)] {
            let s = String::from_utf8_lossy(bytes);
            for secret in [TOKEN, MINTED, "NXAAAAAAAAAAAAAAAAAA"] {
                assert!(!s.contains(secret), "{what} holds a secret: {s}");
            }
        }
        // a second create never overwrites the state of the first
        let (mut o2, mut e2) = (Vec::new(), Vec::new());
        assert_eq!(
            cli(
                &args("create", &tok, &state),
                &mut o2,
                &mut e2,
                |_, _, _| Ok(d.clone())
            ),
            2
        );
        let (mut o, mut e) = (Vec::new(), Vec::new());
        let code = cli(
            &args("teardown", &tok, &state),
            &mut o,
            &mut e,
            |_, _, _| Ok(d.clone()),
        );
        assert_eq!(code, 0, "{}", String::from_utf8_lossy(&e));
        assert!(d.ids().is_empty());
        assert!(!state.exists());
        for bytes in [&o, &e] {
            let s = String::from_utf8_lossy(bytes);
            assert!(!s.contains(TOKEN) && !s.contains(MINTED), "{s}");
        }
    }

    // Deny: a token file at 0644 is refused before any connection, and the refusal does not show the token.
    #[test]
    fn the_cli_refuses_a_0644_token_file_before_connecting() {
        let dir = scratch("cli-644");
        let tok = token_file(&dir, 0o644);
        let state = dir.join("state.json");
        let (mut o, mut e) = (Vec::new(), Vec::new());
        let mut connected = false;
        let code = cli(&args("create", &tok, &state), &mut o, &mut e, |_, _, _| {
            connected = true;
            Ok(Double::default())
        });
        assert_eq!(code, 2);
        assert!(!connected);
        assert!(!state.exists());
        let s = String::from_utf8_lossy(&e);
        assert!(s.contains("0644") && !s.contains(TOKEN), "{s}");
        assert!(o.is_empty());
    }

    #[test]
    fn teardown_refuses_a_state_file_of_another_run_or_endpoint() {
        let dir = scratch("cli-state");
        let tok = token_file(&dir, 0o600);
        let state = dir.join("state.json");
        let ep = Endpoint::parse("https://192.168.98.2:7445").unwrap();
        let created = vec![Created {
            kind: Kind::Tenant,
            id: "te_9".into(),
            name: "scn-x".into(),
            parents: Vec::new(),
        }];
        let other = SyntheticIdentities::new(42, "r2").unwrap();
        write_state(&state, &state_json(&other, &ep, &created)).unwrap();
        let (mut o, mut e) = (Vec::new(), Vec::new());
        assert_eq!(
            cli(
                &args("teardown", &tok, &state),
                &mut o,
                &mut e,
                |_, _, _| Ok(Double::default())
            ),
            2
        );
        let ep2 = Endpoint::parse("https://10.0.0.1:7445").unwrap();
        std::fs::remove_file(&state).unwrap();
        write_state(&state, &state_json(&plan(), &ep2, &created)).unwrap();
        assert_eq!(
            cli(
                &args("teardown", &tok, &state),
                &mut o,
                &mut e,
                |_, _, _| Ok(Double::default())
            ),
            2
        );
        // the right run, but the file widened to 0644: refused
        std::fs::remove_file(&state).unwrap();
        write_state(&state, &state_json(&plan(), &ep, &created)).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            cli(
                &args("teardown", &tok, &state),
                &mut o,
                &mut e,
                |_, _, _| Ok(Double::default())
            ),
            2
        );
        // and at 0600 it is read back exactly
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_state(&state, &plan(), &ep).unwrap(), created);
    }

    #[test]
    fn plan_prints_the_names_without_any_connection() {
        let (mut o, mut e) = (Vec::new(), Vec::new());
        let a: Vec<String> = ["plan", "--seed", "42", "--run-id", "r1"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        assert_eq!(
            cli(&a, &mut o, &mut e, |_, _, _| -> Result<Double, String> {
                unreachable!()
            }),
            0
        );
        assert!(
            String::from_utf8(o)
                .unwrap()
                .contains("bucket scn-r1-000000000000002a-b")
        );
    }
}
