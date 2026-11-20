//! S5.8 slice 9 (WP-D4-08 task 1, delivery half): the agent's HAProxy reconciler on a frontend host (SEAM-12 §3.10.4
//! `Managed`; OD-NET-01 interim: rendering in the management authority, delivery (a) by the frontend host's agent).
//!
//! With node.toml's `[frontend]` (interim (D3), replaced by the assignment record (SEAM-11/12)) the thread
//! `frontend-reconcile` keeps `nv-stx-frontend` on the bound group's rendering, at start and every `poll_s`. Each pass
//! ([`Reconciler::pass`]):
//! 1. fetches the rendering through [`FrontendSource`]: in production CP-023's closed internal op
//!    `ingress_group.frontend_config.internal` ([`production::Cp023Source`]), which carries no principal and names no
//!    group or frontend (SEAM-14 owner ruling, nv-stx7, 20 Nov 2026 (S5.8 slice 9, option b));
//! 2. does nothing when the digest is the one `applied.json` records (after a HAProxy restart the installed file
//!    persists, so nothing is reloaded): the pass only counts as unchanged;
//! 3. re-checks the text, whatever CP-023 checked: `nv_stx_net::haproxy::lint` (INV-NET-07), SHA-256(text) = digest,
//!    the header names the bound frontend at the fetched revision, every `crt` is this group's readiness client pem and
//!    every `ca-file` the service-plane CA, and each named file EXISTS. Existence is metadata only ([`Apply::
//!    file_present`]: one `stat`, never an open, a read or a directory listing; XO ruling R1: `keys/frontend` is
//!    traverse-only for the agent's group). Any failure REFUSES the pass: nothing written, nothing reloaded, the old
//!    configuration stays live;
//! 4. writes ONLY `haproxy.cfg.new` (`fsync`, then the directory's `fsync`). The agent never writes, renames or reads
//!    `haproxy.cfg` and runs no HAProxy binary;
//! 5. asks the helper for `UnitControl { nv-stx-frontend.service, Reload }` and waits for its result. The unit's
//!    `ExecReload`, run as `nvstx-frontend`, checks the candidate, installs it and signals HAProxy ("ExecReload"
//!    below). Only a successful Reload records `applied {revision, digest}` in `applied.json` (atomically). A failed
//!    Reload (the check refused the candidate, or the helper refused or did not answer) leaves the old configuration
//!    live and `applied` unchanged, and records the refusal reason; the next pass retries.
//!
//! **Backoff** (the XO's M1: HAProxy stopped, or a digest the unit's check always refuses, would otherwise send a
//! Reload every poll). A rendering that fails (refused or a failed Reload) is not attempted again until its backoff runs
//! out: the poll period after the first failure, doubled per identical repeat (same digest, revision and reason), at
//! most [`BACKOFF_CAP`] (5 minutes). Meanwhile each pass still fetches, the change detector, but checks, writes and
//! reloads nothing ([`Pass::BackingOff`]). A new digest or revision is attempted at once; a different reason restarts
//! at the poll period; a success or an unchanged pass clears it. Fetch failures send nothing and are not backed off.
//! The per-change audit is the same. On the helper's side, `results/` stays bounded: it removes the result file of
//! each request that leaves its 256-entry done ring.
//!
//! **ExecReload** (XO ruling R1, 20 November 2026; the kit of row 53s58 copies it). The command, run as
//! `nvstx-frontend` in the frontend directory, is exactly
//! `haproxy -c -q -f haproxy.cfg.new && mv haproxy.cfg.new haproxy.cfg && kill -USR2 $MAINPID`. As unit lines (a
//! shell for `&&`; systemd turns `$$` into `$`, and the shell reads `MAINPID` from the environment systemd sets for
//! `ExecReload`):
//!
//! ```text
//! WorkingDirectory=/var/lib/nv-stx/services/frontend
//! ExecReload=/bin/sh -c 'haproxy -c -q -f haproxy.cfg.new && mv haproxy.cfg.new haproxy.cfg && kill -USR2 $$MAINPID'
//! ```
//!
//! A refused check exits non-zero before the `mv`: the live `haproxy.cfg` is untouched, `systemctl reload` fails and
//! the helper answers a refusal.
//!
//! **Audit** (XO ruling R2; the SEAM-14 ruling's condition 5): ONE `mgt.frontend_config.internal_read` record per
//! change ([`ChangeAudit`]): a new revision applied, or a refusal reason other than the last recorded one. A repeated
//! identical refusal and an unchanged poll write nothing; unchanged polls only increment [`Reconciler::unchanged`] (no
//! `nvstx_` metric: the agent has no cheap in-process counter pattern for one). The actor is this agent service
//! instance; no principal is ever stamped.
//!
//! The files live in `/var/lib/nv-stx/services/frontend/` (SEAM-19 §3.9 "third-party config"). The directory is the
//! kit's (the agent never creates it): writable by the agent and by `nvstx-frontend` (the `mv`), with its group
//! inherited by the candidate so HAProxy can read it. No new `HelperAction`: the reload is the existing `Reload` of the
//! one unit the helper accepts it for.

pub(crate) mod audit;
pub(crate) mod production;

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use nv_stx_extension_api::provider_channel::host::{NestedAnswer, NestedRequest};
use nv_stx_mgmt_api::dispatch::{DispatchRequest, DispatchResponse};
use nv_stx_net::haproxy::{READINESS_CA_FILE, Token, readiness_client_pem};
use nv_stx_types::id::IngressGroupId;

use crate::mgmt::cluster_dispatch::RouteFailure;

/// The rendering the source answered: the text, its SHA-256 (64 lowercase hex, as sent) and the group's
/// `IngressRevision`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Fetched {
    pub(crate) text: String,
    pub(crate) digest: String,
    pub(crate) revision: u64,
}

/// Why a fetch gave no rendering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum FetchError {
    /// Nothing answered (no session, no storage, a timeout): retried next pass.
    Unavailable(String),
    /// CP-023 refused: the registered code (or status) it answered.
    Refused(String),
    /// The answer was not `{text, digest, revision}`.
    Malformed(&'static str),
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(d) => write!(f, "unavailable: {d}"),
            Self::Refused(c) => write!(f, "refused: {c}"),
            Self::Malformed(w) => write!(f, "malformed answer: {w}"),
        }
    }
}

/// Where the rendering comes from (production: [`production::Cp023Source`]).
pub(crate) trait FrontendSource {
    /// One fetch of this node's bound rendering.
    ///
    /// # Errors
    /// [`FetchError`].
    fn fetch(&self) -> Result<Fetched, FetchError>;
}

/// A change one pass made, the subject of its one audit record (module docs, "Audit").
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Change {
    /// A new revision is live: `prior` the revision `applied.json` held before (0: none).
    Applied { prior: u64, revision: u64 },
    /// The pass was refused with this registered SEAM-20 code (a reason other than the last recorded one).
    Refused { code: &'static str },
}

/// The audit sink of reconcile changes (production: [`production::JournalAudit`], the J1
/// `mgt.frontend_config.internal_read` record). The actor is this agent service instance; no principal is ever stamped.
pub(crate) trait ChangeAudit {
    /// Records one change of `binding`.
    ///
    /// # Errors
    /// The record was not written: the change stays unrecorded and the next pass that sees it records it.
    fn record(&self, binding: &Binding, change: &Change) -> Result<(), String>;
}

/// The disk and the helper (production: [`production::DiskApply`]).
pub(crate) trait Apply {
    /// Whether a regular file exists at `path`, from its metadata only: never an open, a read or a directory listing
    /// (XO ruling R1). `Err` when it cannot be established (a refusal: never assumed present).
    ///
    /// # Errors
    /// The reason it cannot be established.
    fn file_present(&self, path: &str) -> Result<bool, String>;
    /// Writes `haproxy.cfg.new` with `text`, `fsync`s it and `fsync`s its directory. The only file the agent writes for
    /// HAProxy.
    ///
    /// # Errors
    /// The write's failure.
    fn write_new(&self, text: &str) -> Result<(), String>;
    /// Removes `haproxy.cfg.new` (a candidate that could not be written whole).
    fn discard_new(&self);
    /// Asks the helper to reload `nv-stx-frontend.service` (module docs, "ExecReload") and waits for its result.
    ///
    /// # Errors
    /// The helper's refusal (the check refused the candidate, or the request was refused), or no result.
    fn reload(&self) -> Result<(), String>;
    /// The persisted `applied.json`, `None` when absent or unreadable.
    fn read_applied(&self) -> Option<Applied>;
    /// Persists `applied.json` atomically.
    ///
    /// # Errors
    /// The write's failure.
    fn write_applied(&self, applied: &Applied) -> Result<(), String>;
}

/// The rendering HAProxy runs: the revision and digest the last successful reload installed.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Applied {
    /// The group's `IngressRevision`, a decimal string (SEAM-02: generations in JSON are decimal strings).
    pub(crate) revision: String,
    /// SHA-256 of the installed text, 64 lowercase hex.
    pub(crate) digest: String,
}

/// This node's binding, typed (node.toml `[frontend]`, checked at load).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Binding {
    pub(crate) group: IngressGroupId,
    pub(crate) frontend: Token,
}

impl Binding {
    /// The typed binding of node.toml's `[frontend]`; `None` only if a value the load checked does not parse (never
    /// expected: the parser applies the same rules).
    pub(crate) fn of(f: &nv_stx_config::bootstrap::Frontend) -> Option<Self> {
        Some(Self {
            group: IngressGroupId::parse_text(&f.ingress_group)
                .ok()
                .filter(|g| g.to_text() == f.ingress_group)?,
            frontend: Token::new(&f.frontend)?,
        })
    }
}

/// Why a pass refused a rendering before any reload: nothing reloaded, the old configuration live.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// `lint` found violations (INV-NET-07); the first rule's name.
    Lint(String),
    /// SHA-256(text) is not the digest sent.
    DigestMismatch,
    /// The header does not name the bound frontend at the fetched revision.
    Header,
    /// A `crt` other than this group's readiness client pem, or a `ca-file` other than the service-plane CA.
    ForeignFile(String),
    /// A named file does not exist.
    MissingFile(String),
    /// A named file's existence cannot be established.
    Unverifiable(String),
    /// The candidate could not be written.
    Write(String),
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Lint(r) => write!(f, "lint refused the text ({r})"),
            Self::DigestMismatch => f.write_str("SHA-256 of the text is not the digest sent"),
            Self::Header => {
                f.write_str("the header does not name the bound frontend at this revision")
            }
            Self::ForeignFile(p) => write!(f, "the text names a file outside the binding: {p}"),
            Self::MissingFile(p) => write!(f, "a file the text names is missing: {p}"),
            Self::Unverifiable(p) => write!(f, "a file the text names cannot be checked: {p}"),
            Self::Write(e) => write!(f, "the candidate could not be written: {e}"),
        }
    }
}

/// What one pass did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Pass {
    /// The digest is the applied one: nothing done.
    Unchanged,
    /// The candidate was written and the Reload succeeded; `applied.json` records it. `prior`: the revision it held
    /// before (0: none).
    Applied { prior: u64, revision: u64 },
    /// Refused before any reload (nothing reloaded).
    Refused { revision: u64, reason: Refusal },
    /// No rendering this pass.
    FetchFailed(FetchError),
    /// The candidate was written, but the Reload failed: the old configuration live, `applied` unchanged, retried
    /// next pass.
    ReloadFailed { revision: u64, reason: String },
    /// The same rendering failed the same way before and its backoff has not run out ([`BACKOFF_CAP`]): nothing
    /// checked, written or reloaded this pass.
    BackingOff { revision: u64 },
}

/// The registered name of a SEAM-20 code (the producer checks registration, SEAM-18 §3.5); `ERR_INTERNAL` if absent.
fn registered(code: nv_stx_errors::ErrorCode) -> &'static str {
    nv_stx_errors::registry::lookup(code).map_or("ERR_INTERNAL", |e| e.name())
}

impl Pass {
    /// A refused pass's audit key (equal keys are the same reason: recorded once) and its registered SEAM-20 code;
    /// `None` for [`Pass::Unchanged`] and [`Pass::Applied`]. A key never holds a varying error text, so a repeated
    /// failure keeps its key.
    pub(crate) fn refusal(&self) -> Option<(String, &'static str)> {
        use nv_stx_errors::{err, net};
        let render = registered(net::NET_FRONTEND_RENDER_INVALID);
        Some(match self {
            Self::Unchanged | Self::Applied { .. } | Self::BackingOff { .. } => return None,
            Self::Refused { reason, .. } => match reason {
                Refusal::Lint(rule) => (format!("lint:{rule}"), render),
                Refusal::DigestMismatch => ("digest".to_owned(), render),
                Refusal::Header => ("header".to_owned(), render),
                Refusal::ForeignFile(p) => (format!("foreign_file:{p}"), render),
                Refusal::MissingFile(p) => (
                    format!("missing_file:{p}"),
                    registered(err::ERR_FAILED_PREREQUISITE),
                ),
                Refusal::Unverifiable(p) => (
                    format!("unverifiable:{p}"),
                    registered(err::ERR_FAILED_PREREQUISITE),
                ),
                Refusal::Write(_) => ("write".to_owned(), registered(err::ERR_PERSISTENCE_FAILED)),
            },
            Self::ReloadFailed { .. } => (
                "reload".to_owned(),
                registered(err::ERR_DEPENDENCY_UNAVAILABLE),
            ),
            Self::FetchFailed(e) => match e {
                FetchError::Unavailable(_) => (
                    "fetch_unavailable".to_owned(),
                    registered(err::ERR_PROVIDER_UNAVAILABLE),
                ),
                // CP-023's own code when it is registered; an absent or unknown one is ERR_UNKNOWN_CODE
                FetchError::Refused(c) => (
                    format!("fetch_refused:{c}"),
                    nv_stx_errors::registry::lookup_name(c)
                        .map_or_else(|| registered(err::ERR_UNKNOWN_CODE), |e| e.name()),
                ),
                FetchError::Malformed(w) => (
                    format!("fetch_malformed:{w}"),
                    registered(err::ERR_MALFORMED_MESSAGE),
                ),
            },
        })
    }
}

/// SHA-256 of `b`, lowercase hex.
pub(crate) fn sha256_hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    nv_stx_package::sha256(b)
        .iter()
        .fold(String::with_capacity(64), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

/// The files `text` names: each `(directive, path)` for `crt` and `ca-file`.
fn named_files(text: &str) -> Vec<(&str, &str)> {
    text.lines()
        .flat_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            w.windows(2)
                .filter(|p| matches!(p, ["crt" | "ca-file", _]))
                .filter_map(|p| Some((*p.first()?, *p.get(1)?)))
                .collect::<Vec<_>>()
        })
        .collect()
}

/// The longest wait between two attempts at the same failing rendering (the XO's M1): 5 minutes.
pub(crate) const BACKOFF_CAP: Duration = Duration::from_secs(300);

/// The default poll period ([`nv_stx_config::bootstrap::DEFAULT_FRONTEND_POLL_S`]), the first backoff step.
const DEFAULT_POLL: Duration = Duration::from_secs(5);

/// A monotonic clock: the time since some fixed origin (production: the reconciler's start).
pub(crate) type Clock = Arc<dyn Fn() -> Duration + Send + Sync>;

/// The backoff of one failing rendering (module docs, "Backoff").
#[derive(Clone, Debug, PartialEq, Eq)]
struct Backoff {
    /// The rendering that failed: its digest and revision.
    digest: String,
    revision: u64,
    /// The failure's key ([`Pass::refusal`]).
    reason: String,
    /// The current step: the poll period, doubled per identical repeat, at most [`BACKOFF_CAP`].
    delay: Duration,
    /// The clock reading before which the same rendering is not attempted again.
    until: Duration,
}

/// The decide-and-apply over a source, an applier and an audit sink (module docs), with the audit and backoff state
/// of this run.
pub(crate) struct Reconciler<S, A, U> {
    pub(crate) binding: Binding,
    pub(crate) source: S,
    pub(crate) apply: A,
    pub(crate) audit: U,
    /// The last recorded change: `applied` or a refusal's key. In memory: after a restart the first change is
    /// recorded again.
    last: Option<String>,
    /// Passes that found nothing to do since start (the XO's R2 counter; no `nvstx_` metric, module docs).
    pub(crate) unchanged: u64,
    /// The poll period: the first backoff step.
    poll: Duration,
    clock: Clock,
    /// The failing rendering's backoff, if any (in memory: a restart attempts at once).
    backoff: Option<Backoff>,
}

/// The [`Reconciler::last`] value of an applied change.
const LAST_APPLIED: &str = "applied";

impl<S: FrontendSource, A: Apply, U: ChangeAudit> Reconciler<S, A, U> {
    /// A reconciler with no change recorded yet, the default poll period and a monotonic clock from now.
    pub(crate) fn new(binding: Binding, source: S, apply: A, audit: U) -> Self {
        let origin = std::time::Instant::now();
        Self {
            binding,
            source,
            apply,
            audit,
            last: None,
            unchanged: 0,
            poll: DEFAULT_POLL,
            clock: Arc::new(move || origin.elapsed()),
            backoff: None,
        }
    }

    /// The same with poll period `poll` (the first backoff step) and clock `clock`.
    pub(crate) fn with_timing(mut self, poll: Duration, clock: Clock) -> Self {
        self.poll = poll;
        self.clock = clock;
        self
    }

    /// One pass (module docs, steps 1-5), then its backoff (module docs, "Backoff") and its audit (module docs,
    /// "Audit").
    pub(crate) fn pass(&mut self) -> Pass {
        let now = (self.clock)();
        let (pass, attempted) = self.reconcile(now);
        self.schedule(&pass, attempted, now);
        self.account(&pass);
        pass
    }

    /// The backoff half of a pass (the XO's M1). A success or an unchanged pass clears it. A failed attempt at a
    /// rendering backs it off: by the poll period after a first failure, a change of rendering or a different reason;
    /// by double the last step (at most [`BACKOFF_CAP`]) after the same failure of the same rendering again.
    fn schedule(&mut self, pass: &Pass, attempted: Option<(String, u64)>, now: Duration) {
        match pass {
            Pass::Unchanged | Pass::Applied { .. } => self.backoff = None,
            Pass::BackingOff { .. } | Pass::FetchFailed(_) => {}
            Pass::Refused { .. } | Pass::ReloadFailed { .. } => {
                let (Some((digest, revision)), Some((reason, _))) = (attempted, pass.refusal())
                else {
                    return;
                };
                let delay = match &self.backoff {
                    Some(b)
                        if b.digest == digest && b.revision == revision && b.reason == reason =>
                    {
                        b.delay.saturating_mul(2).min(BACKOFF_CAP)
                    }
                    _ => self.poll.min(BACKOFF_CAP),
                };
                self.backoff = Some(Backoff {
                    digest,
                    revision,
                    reason,
                    delay,
                    until: now.saturating_add(delay),
                });
            }
        }
    }

    /// The audit half of a pass: count an unchanged poll, record an applied revision, record a refusal whose reason
    /// is not the last recorded one.
    fn account(&mut self, pass: &Pass) {
        let (key, change) = match pass {
            Pass::Unchanged => {
                self.unchanged = self.unchanged.saturating_add(1);
                return;
            }
            Pass::Applied { prior, revision } => (
                LAST_APPLIED.to_owned(),
                Change::Applied {
                    prior: *prior,
                    revision: *revision,
                },
            ),
            p => {
                let Some((key, code)) = p.refusal() else {
                    return;
                };
                if self.last.as_deref() == Some(key.as_str()) {
                    // the same reason as the last record: no record, the reason is not new
                    return;
                }
                (key, Change::Refused { code })
            }
        };
        match self.audit.record(&self.binding, &change) {
            Ok(()) => self.last = Some(key),
            // SEAM-18 INV-TEL-02: an unwritten record is not taken as recorded; the next pass that sees the change
            // records it
            Err(e) => tracing::warn!(f.reason = %e, f.change = ?change,
                "frontend: the reconcile change's audit record was not written"),
        }
    }

    /// Steps 1-5 (module docs) at clock reading `now`, and the rendering attempted (its digest and revision), if the
    /// pass got as far as the checks.
    fn reconcile(&self, now: Duration) -> (Pass, Option<(String, u64)>) {
        let f = match self.source.fetch() {
            Ok(f) => f,
            Err(e) => {
                tracing::debug!(f.reason = %e, "frontend: no rendering this pass; HAProxy keeps its configuration");
                return (Pass::FetchFailed(e), None);
            }
        };
        let revision = f.revision;
        let applied = self.apply.read_applied();
        if applied.as_ref().is_some_and(|a| a.digest == f.digest) {
            return (Pass::Unchanged, None);
        }
        // the XO's M1: the same failing rendering is not attempted again before its backoff runs out, so no candidate
        // is written and no Reload is sent; another digest or revision is attempted at once
        if self
            .backoff
            .as_ref()
            .is_some_and(|b| b.digest == f.digest && b.revision == f.revision && now < b.until)
        {
            return (Pass::BackingOff { revision }, None);
        }
        let attempted = Some((f.digest.clone(), revision));
        (self.attempt(f, applied), attempted)
    }

    /// Steps 3-5 (module docs) for a rendering that is not the applied one.
    fn attempt(&self, f: Fetched, applied: Option<Applied>) -> Pass {
        let revision = f.revision;
        let prior = applied
            .and_then(|a| a.revision.parse::<u64>().ok())
            .unwrap_or(0);
        if let Err(reason) = self.checked(&f) {
            // SEAM-12 INV-NET-07: a refused rendering is never written or reloaded; the old configuration stays live
            tracing::debug!(f.reason = %reason, f.revision = revision,
                "frontend: the rendering is refused; HAProxy keeps its configuration");
            return Pass::Refused { revision, reason };
        }
        if let Err(e) = self.apply.write_new(&f.text) {
            self.apply.discard_new();
            return Pass::Refused {
                revision,
                reason: Refusal::Write(e),
            };
        }
        if let Err(reason) = self.apply.reload() {
            tracing::debug!(f.reason = %reason, f.revision = revision,
                "frontend: the reload failed; the old configuration is live, applied is unchanged and the next pass retries");
            return Pass::ReloadFailed { revision, reason };
        }
        let record = Applied {
            revision: revision.to_string(),
            digest: f.digest,
        };
        if let Err(e) = self.apply.write_applied(&record) {
            // the reload ran; the next pass sees the old record, re-checks the same text and reloads once more
            tracing::warn!(f.reason = %e, f.revision = revision, "frontend: applied.json could not be written");
        }
        Pass::Applied { prior, revision }
    }

    /// Step 3's checks (module docs).
    fn checked(&self, f: &Fetched) -> Result<(), Refusal> {
        // SEAM-12 INV-NET-07: the agent lints again before delivery, whatever the renderer checked
        if let Err(v) = nv_stx_net::haproxy::lint(&f.text) {
            return Err(Refusal::Lint(
                v.first()
                    .map(|x| format!("{:?}", x.rule))
                    .unwrap_or_default(),
            ));
        }
        if sha256_hex(f.text.as_bytes()) != f.digest {
            return Err(Refusal::DigestMismatch);
        }
        let header = format!(
            "# frontend {}, ingress revision {}, ",
            self.binding.frontend.as_str(),
            f.revision
        );
        if !f.text.lines().take(2).any(|l| l.starts_with(&header)) {
            return Err(Refusal::Header);
        }
        let pem = readiness_client_pem(&self.binding.group);
        for (directive, path) in named_files(&f.text) {
            let own = match directive {
                "crt" => path == pem,
                _ => path == READINESS_CA_FILE,
            };
            if !own {
                return Err(Refusal::ForeignFile(path.to_owned()));
            }
            match self.apply.file_present(path) {
                Ok(true) => {}
                Ok(false) => return Err(Refusal::MissingFile(path.to_owned())),
                Err(e) => return Err(Refusal::Unverifiable(format!("{path}: {e}"))),
            }
        }
        Ok(())
    }
}

/// The internal op's route to CP-023's supervised session (production: `mgmt::providers::ProviderSet`).
pub(crate) trait InternalRoute: Send + Sync {
    /// Sends `request` on the internal method, serving its nested host methods through `relay`.
    ///
    /// # Errors
    /// [`RouteFailure`].
    fn internal(
        &self,
        request: &DispatchRequest,
        relay: &mut dyn FnMut(&[u8; 32], NestedRequest<'_>) -> NestedAnswer,
    ) -> Result<DispatchResponse, RouteFailure>;
}

#[cfg(test)]
mod tests;
