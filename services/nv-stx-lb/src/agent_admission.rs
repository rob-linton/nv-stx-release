//! WP-D3-17 L2: the lb's service decision from nv-stx-agent over `agent.svcadmit.local` (the lead's ruling (i): the
//! agent's socket, both directions, no file written into the lb's directory), with the provisioned `admission_result`
//! file as the fallback in a `dev-*` trust domain only (the XO's condition: a provisioned file bypasses the agent's
//! revocation-checked renewal, so it is never a production source).
//!
//! * **Socket.** `<runtime_dir>/`[`AGENT_SOCKET`] (SEAM-12 0x0008, the agent's), a `std` Unix stream with
//!   [`IO_TIMEOUT`] on every read and write; no configuration key.
//! * **Exchange.** `nv_stx_identity::svcadmit::fetch_service_decision` for role Lb: the agent's parameters, the lb's
//!   P-256 point and its proof (signed by the lb's own key store once per key and parameters, [`AgentClient`]'s
//!   cache), then the decision. The decision is unverified here: the caller checks it in full
//!   (`admission::Identity::adopt`, `admission::ProductBase::identity`), the XO's skew cap included.
//! * **Start** ([`AgentClient::fetch_at_start`]): no socket, or a refusal other than `ID_ADMISSION_MISSING`, is no agent
//!   decision at once; `ID_ADMISSION_MISSING` (the agent has not yet obtained one for this key) is retried every
//!   [`START_RETRY`] for at most [`START_WAIT`].
//! * **Refresh** ([`refresh`], CP-021 builds): the agent is polled every `svcadmit::poll_interval_ms` of the current
//!   decision (a quarter of its lifetime); a new decision that passes every check becomes the lb's identity and is sent
//!   to the session supervisor, which re-forms each storage session on it before the old decision's `not_after`
//!   (make-before-break, `main`). A refusal or an outage keeps the current decision until its own expiry (fail closed:
//!   storage then refuses the lb's dispatches).

use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nv_stx_identity::keystore::ServiceKeyStore;
use nv_stx_identity::svcadmit::{self, FetchError, PopCache, RefusalCode};
use nv_stx_types::topology::ServiceRole;

use crate::admission::{SERVICE_KEY_NAME, service_point};

/// The agent's service-admission socket under the runtime directory (SEAM-12 0x0008).
pub(crate) const AGENT_SOCKET: &str = "agent/svcadmit.sock";
/// The readiness reason while the lb holds no usable decision in a non-`dev-*` trust domain (`STATUS=`, WARN).
pub(crate) const MISSING_REASON: &str = "service_admission_lb_missing";
/// Every read and write on the agent's socket.
const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// The longest start wait while the agent answers `ID_ADMISSION_MISSING`.
pub(crate) const START_WAIT: Duration = Duration::from_secs(10);
/// The start wait's retry period.
pub(crate) const START_RETRY: Duration = Duration::from_millis(250);
/// The configuration generation the lb's proof signs: none is tracked yet, so always 1.
const CONFIG_GENERATION: u64 = 1;

/// Why a fetch returned no decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fetched {
    /// No agent listens (connect refused, no socket).
    NoAgent,
    /// The agent refused, with this code.
    Refused(RefusalCode),
    /// The exchange failed.
    Failed(FetchError),
}

impl Fetched {
    /// A stable name for the logs.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Fetched::NoAgent => "no_agent",
            Fetched::Refused(c) => c.as_str(),
            Fetched::Failed(FetchError::Closed) => "closed",
            Fetched::Failed(FetchError::Malformed) => "malformed",
            Fetched::Failed(FetchError::Sign) => "sign",
            Fetched::Failed(FetchError::Refused(c)) => c.as_str(),
        }
    }
}

/// The lb's side of `agent.svcadmit.local`.
pub(crate) struct AgentClient {
    path: PathBuf,
    key: Arc<dyn ServiceKeyStore + Send + Sync>,
    point: Vec<u8>,
    cache: Option<PopCache>,
}

impl core::fmt::Debug for AgentClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-13 INV-ID-14: the key store prints nothing; the path only
        f.debug_struct("AgentClient")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl AgentClient {
    /// The client for the agent under `runtime_dir`, signing with `key`; `None` when the key is not a P-256 key.
    pub(crate) fn new(
        runtime_dir: &Path,
        key: Arc<dyn ServiceKeyStore + Send + Sync>,
    ) -> Option<Self> {
        let point = service_point(&*key)?;
        Some(Self {
            path: runtime_dir.join(AGENT_SOCKET),
            key,
            point,
            cache: None,
        })
    }

    /// One exchange with the agent: the decision bytes, unverified.
    ///
    /// # Errors
    /// [`Fetched`].
    pub(crate) fn fetch(&mut self) -> Result<Vec<u8>, Fetched> {
        let mut s = UnixStream::connect(&self.path).map_err(|_| Fetched::NoAgent)?;
        s.set_read_timeout(Some(IO_TIMEOUT))
            .and_then(|()| s.set_write_timeout(Some(IO_TIMEOUT)))
            .map_err(|_| Fetched::Failed(FetchError::Closed))?;
        let key = Arc::clone(&self.key);
        svcadmit::fetch_service_decision(
            &mut s,
            ServiceRole::Lb,
            &self.point,
            CONFIG_GENERATION,
            &mut self.cache,
            &mut |m| key.sign(SERVICE_KEY_NAME, m).ok(),
        )
        .map_err(|e| match e {
            FetchError::Refused(c) => Fetched::Refused(c),
            e => Fetched::Failed(e),
        })
    }

    /// The start's fetch (module docs): the decision, or `None` with the reason logged.
    pub(crate) fn fetch_at_start(&mut self, wait: Duration, retry: Duration) -> Option<Vec<u8>> {
        let until = Instant::now().checked_add(wait);
        loop {
            match self.fetch() {
                Ok(b) => return Some(b),
                Err(Fetched::Refused(RefusalCode::AdmissionMissing))
                    if Instant::now()
                        .checked_add(retry)
                        .zip(until)
                        .is_some_and(|(next, until)| next < until) =>
                {
                    std::thread::sleep(retry);
                }
                Err(why) => {
                    tracing::info!(
                        outcome = why.name(),
                        socket = %self.path.display(),
                        "no service decision from the agent at start"
                    );
                    return None;
                }
            }
        }
    }
}

/// The refresh loop (module docs, CP-021 builds): polls `client` every quarter of `cur`'s lifetime and sends each
/// adopted identity on `tx`; ends when `tx`'s receiver is gone.
#[cfg(feature = "provider-cp-021")]
pub(crate) async fn refresh(
    mut client: AgentClient,
    mut cur: Arc<crate::admission::Identity>,
    tx: tokio::sync::mpsc::Sender<Arc<crate::admission::Identity>>,
) {
    let mut last: Option<Fetched> = None;
    loop {
        let wait = svcadmit::poll_interval_ms(cur.issued_at_ms, cur.not_after_ms);
        tokio::time::sleep(Duration::from_millis(wait)).await;
        let Ok((c, got)) = tokio::task::spawn_blocking(move || {
            let r = client.fetch();
            (client, r)
        })
        .await
        else {
            tracing::error!("the agent poll task failed; the lb's decision is no longer refreshed");
            return;
        };
        client = c;
        match got {
            // the decision the lb already holds
            Ok(bytes) if bytes == cur.admission_result => last = None,
            Ok(bytes) => {
                last = None;
                let Some((now_ms, _)) = (cur.clock)() else {
                    tracing::warn!("no time to check the agent's decision; the current one stays");
                    continue;
                };
                match cur.adopt(&bytes, now_ms) {
                    Ok(next) => {
                        tracing::info!(
                            admission_generation = next.admission_ref.generation.get(),
                            not_after_ms = next.not_after_ms,
                            "the lb's service decision refreshed by the agent; the storage sessions are re-formed on it"
                        );
                        cur = Arc::new(next);
                        if tx.send(Arc::clone(&cur)).await.is_err() {
                            return;
                        }
                    }
                    // SEAM-13 INV-ID-09: a decision that fails a check is never adopted; the current one ends at its
                    // own not_after
                    Err(rule) => tracing::warn!(
                        rule,
                        "the agent's service decision is refused; the current one stays until its own expiry"
                    ),
                }
            }
            Err(why) => {
                if last != Some(why) {
                    tracing::warn!(
                        outcome = why.name(),
                        not_after_ms = cur.not_after_ms,
                        "the agent served no new service decision; the current one stays until its own expiry"
                    );
                }
                last = Some(why);
            }
        }
    }
}

// the fake agent is shared with the start tests (`config/tests.rs`)
#[cfg(test)]
pub(crate) mod tests;
