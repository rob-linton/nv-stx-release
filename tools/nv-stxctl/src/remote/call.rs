//! `api call <operation> [<param>...] [--file <body.json>] [--if-match <generation>] [--idempotency-key <key>]`
//! (S2.14, WP-D1-14 generated verbs; SEAM-17 §3.24.1, §3.24.2, ADMIN §3 L95): one call of any route of the compiled
//! management registry (`nv_stx_mgmt_api::route::ROUTES`), named by its operation, the OPERATION column `api matrix`
//! prints. The registry is the only source: the request's method, path template, body rule, `If-Match` rule and
//! `Idempotency-Key` rule are the row's, so the command reaches no undocumented route (§3.26 drift check), and a new
//! registry row is callable without a new verb.
//!
//! - **Path:** the row's template with each `{param}` replaced, in template order, by the positional arguments after
//!   the operation; each is 1 to 128 bytes of `[A-Za-z0-9._~-]`, so it can neither leave its segment nor reshape the
//!   request line. A wrong count is a usage error.
//! - **Body:** a `Json` row takes `--file <body.json>`, sent as the file's exact bytes within the row's bound. A body
//!   may carry a secret (an account's password), so the file is read under the token file's rule: a regular file of
//!   mode 0600 or stricter that the caller owns (INV-MGT-37); no body is ever taken from argv. A row with no body
//!   refuses `--file`; a `Chunk` row (an upload's chunk) is `plugins upload`'s.
//! - **`If-Match`:** required with `--if-match <decimal generation>` on an `IfMatchRequired` row, refused elsewhere;
//!   sent as a cluster row's entity tag `"r<n>"` and as a node row's bare `"<n>"` ([`Call::if_match_tag`]).
//! - **`Idempotency-Key`:** a `Required` or `Optional` row carries the caller's key or, without one, a key from the OS
//!   CSPRNG ([`super::idem`]); every failure after the request was built ends with one stderr line naming the key and
//!   the replay command (SEAM-20 §3.26). A `NotApplicable` row refuses the option.
//! - **Refused before any connection (usage, 2):** an operation the registry does not have; a `LocalOnly` row (served
//!   only on `agent.mgmt.local` to `node-root`) or a `Recovery` row (only on `agent.recovery.local`): neither is reachable
//!   over the network endpoint; the `auth.*` session rows, which carry a session token, and are `login` and
//!   `logout`'s (a token is never printed); and (S4.21, [`Call::served_at`]) a row the selected authority does not
//!   serve: a node-only row at `--authority cluster`, a cluster-only row at node authority (SEAM-17 INV-MGT-03: the
//!   endpoint fixes the authority, so the call is refused here rather than sent to be misdirected).
//! - **Cluster authority** (S4.21): a row whose `authorities.cluster` is set is called at `--authority cluster` (or a
//!   cluster profile) over the same transport as `racks snapshot`: the pinned TLS of `--ca-file`, the endpoint and the
//!   token file's bearer, which travels in the Authorization header only.
//! - **Authority:** the node decides. The call carries the session token as every verb does; the node authorizes the
//!   row's `mgmt:` action for the session's roles and answers a refusal as a problem document, which exits by its kind
//!   (403 `forbidden` is 4). A `Reserved` row is callable and answers its honest `ERR_FEATURE_PLANNED`.

use std::path::PathBuf;

use nv_stx_mgmt_api::route::{
    AuthoritySet, BodyKind, IdempotencyRule, Method, ROUTES, RevisionRule, RouteClass,
};

/// The most bytes of one path parameter.
const MAX_PARAM: usize = 128;

/// One parsed `api call`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Call {
    /// The registry operation, e.g. `system.upgrades.get`.
    pub(crate) operation: &'static str,
    /// The row's method.
    pub(crate) method: Method,
    /// The row's template with its parameters filled in.
    pub(crate) path: String,
    /// The body file and the row's bound, for a `Json` row.
    pub(crate) body: Option<(PathBuf, usize)>,
    /// `If-Match`, for an `IfMatchRequired` row.
    pub(crate) if_match: Option<u64>,
    /// Whether the row reads `Idempotency-Key` (`Required` or `Optional`).
    pub(crate) keyed: bool,
    /// The caller's key (already validated); a keyed row without one gets a generated key at run time.
    pub(crate) key: Option<String>,
    /// The positional parameters as given, for the replay line.
    pub(crate) params: Vec<String>,
    /// The authorities the row is served at ([`Call::served_at`] checks the selected one against them).
    pub(crate) authorities: AuthoritySet,
}

impl Call {
    /// The `If-Match` value sent, quotes included. A cluster row's is the agent's entity tag `"r<n>"` (SEAM-17 §3.3;
    /// `cluster_dispatch::revision_of` reads nothing else, and on the declare and system create rows `"r0"` names no
    /// record yet); a node row's stays the bare `"<n>"` its handler compares (trust, config, observability).
    pub(crate) fn if_match_tag(&self) -> Option<String> {
        let g = self.if_match?;
        Some(match std::num::NonZeroU64::new(g) {
            Some(n) if self.authorities.cluster => nv_stx_mgmt_api::meta::Revision::new(n).etag(),
            None if self.authorities.cluster => "\"r0\"".to_owned(),
            _ => format!("\"{g}\""),
        })
    }

    /// (S4.21) Whether the row is served at the selected authority: `cluster` for `--authority cluster` (or a cluster
    /// profile), else node authority.
    ///
    /// # Errors
    /// The usage message for a row of the other authority (module doc, "Refused before any connection").
    pub(crate) fn served_at(&self, cluster: bool) -> Result<(), String> {
        let op = self.operation;
        // SEAM-17 INV-MGT-03: the endpoint fixes the authority on the wire; a row of the other authority is refused
        // here, before any connection, rather than sent to the wrong listener
        match (cluster, self.authorities.node, self.authorities.cluster) {
            (true, _, true) | (false, true, _) => Ok(()),
            (true, _, false) => Err(format!(
                "{op} is a node-authority route, not served at --authority cluster (agent.mgmt.cluster): call it at \
                 node authority, with the node endpoint or a node profile"
            )),
            (false, false, _) => Err(format!(
                "{op} is a cluster-authority route (agent.mgmt.cluster): give --authority cluster with the cluster \
                 endpoint, or a cluster profile"
            )),
        }
    }
}

/// A path parameter: 1 to [`MAX_PARAM`] bytes of `[A-Za-z0-9._~-]`, and never `.` or `..`.
fn param(s: &str) -> Result<&str, String> {
    let ok = !s.is_empty()
        && s.len() <= MAX_PARAM
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'));
    if ok {
        Ok(s)
    } else {
        Err(format!(
            "{s} is not a path parameter: 1-{MAX_PARAM} of [A-Za-z0-9._~-]"
        ))
    }
}

/// `template` with each `{name}` segment replaced, in order, by `params`.
fn fill(template: &str, params: &[&str]) -> Result<String, String> {
    let names: Vec<&str> = template
        .split('/')
        .filter(|s| s.starts_with('{') && s.ends_with('}'))
        .collect();
    if names.len() != params.len() {
        return Err(format!(
            "{template} takes {} path parameter(s) ({}), {} given",
            names.len(),
            names.join(" "),
            params.len()
        ));
    }
    let mut given = params.iter();
    let mut out = Vec::new();
    for seg in template.split('/') {
        if seg.starts_with('{') && seg.ends_with('}') {
            let Some(p) = given.next() else {
                return Err(format!("{template}: a parameter is missing"));
            };
            out.push(param(p)?);
        } else {
            out.push(seg);
        }
    }
    Ok(out.join("/"))
}

/// Parses one `api call`: `operation`, its positional `params`, and the three options as given (`key` already through
/// the SEAM-20 §3.14 validator).
///
/// # Errors
/// A usage message (module doc, "Refused before any connection").
pub(crate) fn parse(
    operation: &str,
    params: &[&str],
    file: Option<&str>,
    if_match: Option<&str>,
    key: Option<String>,
) -> Result<Call, String> {
    let route = ROUTES
        .iter()
        .find(|r| r.operation.0 == operation)
        .ok_or_else(|| {
            format!("{operation} is not an operation of this nv-stxctl's registry (`api matrix` lists the node's)")
        })?;
    // SEAM-17 INV-MGT-03: the endpoint fixes the authority; a local-only or recovery row is never on the network one
    match route.class {
        // a product row is the cluster's today; the authority check below decides it
        RouteClass::Builtin | RouteClass::Reserved { .. } | RouteClass::ProductDispatch { .. } => {}
        RouteClass::LocalOnly => {
            return Err(format!(
                "{operation} is served only on agent.mgmt.local to node-root, never over the network"
            ));
        }
        RouteClass::Recovery { .. } => {
            return Err(format!(
                "{operation} is served only on agent.recovery.local (`nv-stxctl recovery ...`)"
            ));
        }
    }
    // which of node and cluster the call is sent at is the caller's authority, checked by `Call::served_at`; a row
    // served at neither is reachable at no network endpoint
    if !route.authorities.node && !route.authorities.cluster {
        return Err(format!(
            "{operation} is served at neither node nor cluster authority"
        ));
    }
    // SEAM-17 INV-MGT-37: a session token is never printed; `login` writes it to the 0600 token file
    if operation.starts_with("auth.") {
        return Err(format!("{operation} is `login` and `logout`'s"));
    }
    let path = fill(route.path_template, params)?;
    let body = match (route.body, file) {
        (BodyKind::Json { max_bytes }, Some(f)) => Some((
            PathBuf::from(f),
            usize::try_from(max_bytes).unwrap_or(usize::MAX),
        )),
        (BodyKind::Json { .. }, None) => {
            return Err(format!("{operation} needs --file <body.json>"));
        }
        (BodyKind::None, None) => None,
        (BodyKind::None, Some(_)) => return Err(format!("{operation} takes no --file")),
        (BodyKind::Chunk { .. }, _) => {
            return Err(format!("{operation} is `plugins upload`'s (chunked)"));
        }
    };
    let if_match = match (route.revision, if_match) {
        (RevisionRule::IfMatchRequired, Some(g)) => Some(
            g.parse::<u64>()
                .ok()
                .filter(|_| g.bytes().all(|b| b.is_ascii_digit()))
                .ok_or_else(|| format!("--if-match {g} is not a decimal generation"))?,
        ),
        (RevisionRule::IfMatchRequired, None) => {
            return Err(format!("{operation} needs --if-match <generation>"));
        }
        // (S2.7 task 3) a create has no revision to match: the agent refuses an If-Match on one (412), so none is sent
        (RevisionRule::None | RevisionRule::Create, None) => None,
        (RevisionRule::None | RevisionRule::Create, Some(_)) => {
            return Err(format!("{operation} takes no --if-match"));
        }
    };
    let keyed = match route.idempotency {
        IdempotencyRule::Required | IdempotencyRule::Optional => true,
        IdempotencyRule::NotApplicable => false,
    };
    if !keyed && key.is_some() {
        return Err(format!("{operation} takes no --idempotency-key"));
    }
    Ok(Call {
        operation: route.operation.0,
        method: route.method,
        path,
        body,
        if_match,
        keyed,
        key,
        params: params.iter().map(|p| (*p).to_owned()).collect(),
        authorities: route.authorities,
    })
}

/// The stderr line a failed keyed call ends with: its key and the command that replays it.
pub(crate) fn replay_line(c: &Call, key: &str) -> String {
    let mut cmd = format!("nv-stxctl ... api call {}", c.operation);
    for p in &c.params {
        cmd.push(' ');
        cmd.push_str(p);
    }
    if let Some((f, _)) = &c.body {
        cmd.push_str(&format!(" --file {}", f.display()));
    }
    if let Some(g) = c.if_match {
        cmd.push_str(&format!(" --if-match {g}"));
    }
    format!("idempotency key: {key} (replay: {cmd} --idempotency-key {key})")
}
