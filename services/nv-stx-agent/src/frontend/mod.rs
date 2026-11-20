//! S5.8 slice 9 (WP-D4-08 task 1, delivery half): the agent's HAProxy reconciler on a frontend host (SEAM-12 §3.10.4
//! `Managed`; OD-NET-01 interim: rendering in the management authority, delivery (a) by the frontend host's agent).
//!
//! With node.toml's `[frontend]` (interim (D3), replaced by the assignment record (SEAM-11/12)) the thread
//! `frontend-reconcile` keeps `nv-stx-frontend` on the bound group's rendering, at start and every `poll_s`. Each pass
//! ([`Reconciler::pass`]):
//! 1. fetches the rendering through [`FrontendSource`]: in production CP-023's closed internal op
//!    `ingress_group.frontend_config.internal` ([`production::Cp023Source`]), which carries no principal and names no
//!    group or frontend (SEAM-14 owner ruling, nv-stx7, 20 Nov 2026 (S5.8 slice 9, option b)). Each fetch is audited
//!    ([`FetchAudit`]), naming the agent as the actor and no principal;
//! 2. does nothing when the digest is the one `applied.json` records and the installed `haproxy.cfg` still has it
//!    (after a HAProxy restart the file persists, so nothing is reloaded);
//! 3. re-checks the text, whatever CP-023 checked: `nv_stx_net::haproxy::lint` (INV-NET-07), SHA-256(text) = digest,
//!    the header names the bound frontend at the fetched revision, every `crt` is this group's readiness client pem and
//!    every `ca-file` the service-plane CA, and each named file exists. Any failure REFUSES the pass: nothing written,
//!    nothing reloaded, the old configuration stays live, and a `tracing::warn!` names the reason and the revision;
//! 4. writes `haproxy.cfg.new` with `fsync`, runs `<haproxy> -c -f` on it (a failure refuses as in 3), renames it over
//!    `haproxy.cfg` and `fsync`s the directory;
//! 5. asks the helper for `UnitControl { nv-stx-frontend.service, Reload }` and waits for its result; only then does it
//!    record `applied {revision, digest}` in `applied.json` (atomically). A failed reload leaves `applied` as it was, so
//!    the next pass retries.
//!
//! The files live in the agent-owned `/var/lib/nv-stx/services/frontend/` (SEAM-19 §3.9 "third-party config",
//! agent-owned; D2: HAProxy reads it through group read). No new `HelperAction`: the reload is the existing `Reload`
//! of the one unit the helper accepts it for.

pub(crate) mod production;

use std::fmt;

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

/// What a fetch ended as, for its audit record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FetchOutcome<'a> {
    /// A rendering at this revision and digest.
    Served { revision: u64, digest: &'a str },
    /// No rendering.
    Failed(&'a FetchError),
}

/// The audit record of each internal fetch (the XO's condition 3; SEAM-18 owns the fields). The actor is this agent
/// service instance; no principal is ever stamped.
pub(crate) trait FetchAudit {
    /// Records one fetch of `binding`.
    fn fetched(&self, binding: &Binding, outcome: FetchOutcome<'_>);
}

/// The disk, the check binary and the helper (production: [`production::DiskApply`]).
pub(crate) trait Apply {
    /// Whether the file at `path` exists. `Err` when it cannot be established (a refusal: never assumed present).
    ///
    /// # Errors
    /// The reason it cannot be established.
    fn file_present(&self, path: &str) -> Result<bool, String>;
    /// The SHA-256 (lowercase hex) of the installed `haproxy.cfg`, `None` when absent or unreadable.
    fn installed_digest(&self) -> Option<String>;
    /// Writes `haproxy.cfg.new` with `text` and `fsync`s it.
    ///
    /// # Errors
    /// The write's failure.
    fn write_new(&self, text: &str) -> Result<(), String>;
    /// Runs `<haproxy> -c -f haproxy.cfg.new`.
    ///
    /// # Errors
    /// Why the check did not pass.
    fn check_new(&self) -> Result<(), String>;
    /// Removes `haproxy.cfg.new` (a refused candidate).
    fn discard_new(&self);
    /// Renames `haproxy.cfg.new` over `haproxy.cfg` and `fsync`s the directory.
    ///
    /// # Errors
    /// The rename's or the directory sync's failure.
    fn install_new(&self) -> Result<(), String>;
    /// Asks the helper to reload `nv-stx-frontend.service` and waits for its result.
    ///
    /// # Errors
    /// The helper's refusal, or no result.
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

/// Why a pass refused a rendering: nothing was written or reloaded.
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
    /// A named file is missing.
    MissingFile(String),
    /// A named file's presence cannot be established.
    Unverifiable(String),
    /// The candidate could not be written.
    Write(String),
    /// `haproxy -c` did not pass.
    Check(String),
    /// The rename over `haproxy.cfg` failed.
    Install(String),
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
            Self::Check(e) => write!(f, "the haproxy check did not pass: {e}"),
            Self::Install(e) => write!(f, "the candidate could not be installed: {e}"),
        }
    }
}

/// What one pass did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Pass {
    /// The digest is the applied one and installed: nothing done.
    Unchanged,
    /// Installed and reloaded; `applied.json` records it.
    Applied { revision: u64 },
    /// Refused (nothing written, nothing reloaded).
    Refused { revision: u64, reason: Refusal },
    /// No rendering this pass.
    FetchFailed(FetchError),
    /// Installed, but the reload failed: `applied` unchanged, retried next pass.
    ReloadFailed { revision: u64, reason: String },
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

/// The pure decide-and-apply over a source, an applier and an audit sink (module docs).
pub(crate) struct Reconciler<S, A, U> {
    pub(crate) binding: Binding,
    pub(crate) source: S,
    pub(crate) apply: A,
    pub(crate) audit: U,
}

impl<S: FrontendSource, A: Apply, U: FetchAudit> Reconciler<S, A, U> {
    /// One pass (module docs, steps 1-5).
    pub(crate) fn pass(&self) -> Pass {
        let fetched = self.source.fetch();
        match &fetched {
            Ok(f) => self.audit.fetched(
                &self.binding,
                FetchOutcome::Served {
                    revision: f.revision,
                    digest: &f.digest,
                },
            ),
            Err(e) => self.audit.fetched(&self.binding, FetchOutcome::Failed(e)),
        }
        let f = match fetched {
            Ok(f) => f,
            Err(e) => {
                tracing::warn!(f.reason = %e, "frontend: no rendering this pass; HAProxy keeps its configuration");
                return Pass::FetchFailed(e);
            }
        };
        let revision = f.revision;
        let installed = self.apply.installed_digest();
        if self
            .apply
            .read_applied()
            .is_some_and(|a| a.digest == f.digest && installed.as_deref() == Some(&a.digest))
        {
            return Pass::Unchanged;
        }
        if let Err(reason) = self.checked(&f) {
            // SEAM-12 INV-NET-07: a refused rendering is never written or reloaded; the old configuration stays live
            tracing::warn!(f.reason = %reason, f.revision = revision,
                "frontend: the rendering is refused; HAProxy keeps its configuration");
            return Pass::Refused { revision, reason };
        }
        if let Err(reason) = self.installed(&f.text) {
            tracing::warn!(f.reason = %reason, f.revision = revision,
                "frontend: the rendering is refused; HAProxy keeps its configuration");
            return Pass::Refused { revision, reason };
        }
        if let Err(reason) = self.apply.reload() {
            tracing::warn!(f.reason = %reason, f.revision = revision,
                "frontend: the reload failed; applied is unchanged and the next pass retries");
            return Pass::ReloadFailed { revision, reason };
        }
        let applied = Applied {
            revision: revision.to_string(),
            digest: f.digest,
        };
        if let Err(e) = self.apply.write_applied(&applied) {
            // the reload ran; the next pass sees no record, re-checks the same text and reloads once more
            tracing::warn!(f.reason = %e, f.revision = revision, "frontend: applied.json could not be written");
        }
        tracing::info!(
            f.revision = revision,
            "frontend: the rendering is installed and HAProxy reloaded"
        );
        Pass::Applied { revision }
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

    /// Step 4 (module docs): candidate, check, rename.
    fn installed(&self, text: &str) -> Result<(), Refusal> {
        if let Err(e) = self.apply.write_new(text) {
            self.apply.discard_new();
            return Err(Refusal::Write(e));
        }
        if let Err(e) = self.apply.check_new() {
            self.apply.discard_new();
            return Err(Refusal::Check(e));
        }
        self.apply.install_new().map_err(|e| {
            self.apply.discard_new();
            Refusal::Install(e)
        })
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
