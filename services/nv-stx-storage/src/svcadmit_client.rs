//! Storage's side of `agent.svcadmit.local`'s service admission (WP-D3-17 L2; the lead's ruling (i): the role fetches
//! its decision from the agent over that socket, and the agent writes no file into storage's directory).
//!
//! * **Socket.** `<runtime_dir>/`[`AGENT_SOCKET`], the agent's socket under the node runtime directory storage already
//!   names; no configuration key. A connect failure is "no agent" ([`Fetched::NoAgent`]): the bed and a role started
//!   without an agent keep their provisioned `admission_result` (dev-* only, `serve::product_prestart` and
//!   `Identity::load_with_agent`).
//! * **Exchange.** `nv_stx_identity::svcadmit::fetch_service_decision` with storage's service key: the 65-byte point
//!   of its leaf's SPKI and its proof signed by the key store, once per key and parameters ([`Fetcher`] keeps the
//!   proof). Storage tracks no configuration generation yet, so the proof signs generation 1.
//! * **Use.** The bytes are unverified here: the caller checks them in full (`Identity::check_own`), and an
//!   agent-served decision also against the TTL cap (`svcadmit::served_not_after_ok`).
//! * **Start.** [`Fetcher::fetch_at_start`] retries while the agent answers `ID_ADMISSION_MISSING` (it has just been
//!   given the proof and is asking the verifier), for at most [`START_WAIT`].
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use nv_stx_identity::svcadmit::{FetchError, PopCache, RefusalCode, fetch_service_decision};
use nv_stx_types::ServiceRole;

/// The agent's service-admission socket under the node runtime directory (SEAM-12 0x0008, owed).
pub(crate) const AGENT_SOCKET: &str = "agent/svcadmit.sock";
/// The read and write bound of one exchange.
const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a start waits for the agent's first decision while it answers `ID_ADMISSION_MISSING`.
pub(crate) const START_WAIT: Duration = Duration::from_secs(10);
/// The retry step of that wait.
const START_RETRY: Duration = Duration::from_millis(250);
/// The configuration generation storage's proof signs (no configuration generation is tracked yet).
const CONFIG_GENERATION: u64 = 1;
/// An uncompressed P-256 point's length.
const POINT_LEN: usize = 65;

/// `<runtime_dir>/agent/svcadmit.sock`.
pub(crate) fn agent_socket(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join(AGENT_SOCKET)
}

/// What one fetch gave.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Fetched {
    /// The agent served these (unverified) decision bytes.
    Decision(Vec<u8>),
    /// Nothing listens on the socket.
    NoAgent,
    /// The agent refused, with this code.
    Refused(RefusalCode),
    /// The exchange failed (a static reason).
    Failed(&'static str),
}

/// Storage's fetches over one socket with one key: the point, and the proof kept while its message is unchanged.
pub(crate) struct Fetcher {
    socket: PathBuf,
    point: Vec<u8>,
    cache: Mutex<Option<PopCache>>,
}

impl core::fmt::Debug for Fetcher {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Fetcher")
            .field("socket", &self.socket)
            .finish_non_exhaustive()
    }
}

impl Fetcher {
    /// A fetcher on `socket` for the key whose DER SPKI is `spki` (P-256: its last 65 bytes are the uncompressed point),
    /// `None` when it is not one.
    pub(crate) fn new(socket: PathBuf, spki: &[u8]) -> Option<Self> {
        let point = spki.get(spki.len().checked_sub(POINT_LEN)?..)?.to_vec();
        if point.first() != Some(&0x04) {
            return None;
        }
        Some(Self {
            socket,
            point,
            cache: Mutex::new(None),
        })
    }

    /// One exchange; `sign` signs the proof (ASN.1 DER ECDSA P-256 SHA-256 with storage's service key).
    pub(crate) fn fetch(&self, sign: &dyn Fn(&[u8]) -> Option<Vec<u8>>) -> Fetched {
        let Ok(mut s) = UnixStream::connect(&self.socket) else {
            return Fetched::NoAgent;
        };
        if s.set_read_timeout(Some(IO_TIMEOUT)).is_err()
            || s.set_write_timeout(Some(IO_TIMEOUT)).is_err()
        {
            return Fetched::Failed("socket timeouts");
        }
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match fetch_service_decision(
            &mut s,
            ServiceRole::Storage,
            &self.point,
            CONFIG_GENERATION,
            &mut cache,
            &mut |m| sign(m),
        ) {
            Ok(d) => Fetched::Decision(d),
            Err(FetchError::Refused(c)) => Fetched::Refused(c),
            Err(FetchError::Closed) => Fetched::Failed("the exchange ended"),
            Err(FetchError::Malformed) => Fetched::Failed("a malformed answer"),
            Err(FetchError::Sign) => Fetched::Failed("the service key did not sign the proof"),
        }
    }

    /// The agent's first decision at a start: retried every [`START_RETRY`] while the agent answers
    /// `ID_ADMISSION_MISSING`, for at most `wait`; `None` at once when no agent listens, and after any other answer.
    pub(crate) fn fetch_at_start(
        &self,
        sign: &dyn Fn(&[u8]) -> Option<Vec<u8>>,
        wait: Duration,
    ) -> Option<Vec<u8>> {
        let until = Instant::now() + wait;
        loop {
            match self.fetch(sign) {
                Fetched::Decision(d) => return Some(d),
                Fetched::NoAgent => {
                    tracing::info!(
                        socket = %self.socket.display(),
                        "service admission: no agent answers; storage's decision is not agent-served"
                    );
                    return None;
                }
                Fetched::Refused(RefusalCode::AdmissionMissing) if Instant::now() < until => {
                    std::thread::sleep(START_RETRY);
                }
                other => {
                    tracing::warn!(
                        answer = ?other,
                        "service admission: the agent served no decision at start"
                    );
                    return None;
                }
            }
        }
    }
}

/// A stand-in for the agent's side of `agent.svcadmit.local` in tests: a thread on a fresh Unix socket that answers
/// every exchange (parameters, then the role's proof, checked to verify over the parameters' message) with the current
/// [`FakeAgent::set`] reply. Stopped and its socket removed on drop.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod fake {
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use nv_stx_identity::cert::dev_root::svc_pop_message;
    use nv_stx_identity::svcadmit::{
        AdmissionParams, Kind, MAX_REQUEST_BODY, RefusalCode, ServiceDecisionReply, ServicePop,
        decode_canonical, encode_frame, read_frame, write_frame,
    };
    use nv_stx_types::ServiceRole;
    use nv_stx_types::id::NodeId;

    /// What the fake agent answers a proof with.
    pub(crate) type Reply = Result<Vec<u8>, RefusalCode>;

    /// The running fake agent.
    pub(crate) struct FakeAgent {
        /// Its socket.
        pub(crate) socket: PathBuf,
        reply: Arc<Mutex<Reply>>,
        served: Arc<AtomicUsize>,
        stop: Arc<AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl FakeAgent {
        /// A fake agent on `<dir>/<name>` for trust domain `td`, node `node` and device lineage `lineage`, answering
        /// `reply` until [`FakeAgent::set`] changes it.
        pub(crate) fn start(
            dir: &Path,
            name: &str,
            td: &str,
            node: NodeId,
            lineage: [u8; 16],
            reply: Reply,
        ) -> Self {
            let socket = dir.join(name);
            let _ = std::fs::remove_file(&socket);
            let l = UnixListener::bind(&socket).unwrap();
            l.set_nonblocking(true).unwrap();
            let reply = Arc::new(Mutex::new(reply));
            let served = Arc::new(AtomicUsize::new(0));
            let stop = Arc::new(AtomicBool::new(false));
            let (r, n, f, td) = (
                Arc::clone(&reply),
                Arc::clone(&served),
                Arc::clone(&stop),
                td.to_owned(),
            );
            let thread = std::thread::spawn(move || {
                while !f.load(Ordering::Relaxed) {
                    let Ok((mut s, _)) = l.accept() else {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    };
                    s.set_nonblocking(false).unwrap();
                    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    if read_frame(&mut s, &[Kind::AdmissionParamsRequest], MAX_REQUEST_BODY)
                        .is_err()
                    {
                        continue;
                    }
                    let p = encode_frame(
                        Kind::AdmissionParams,
                        &AdmissionParams::new(&td, &node, &lineage),
                    )
                    .unwrap();
                    if write_frame(&mut s, &p).is_err() {
                        continue;
                    }
                    let Ok((_, body)) = read_frame(&mut s, &[Kind::ServicePop], MAX_REQUEST_BODY)
                    else {
                        continue;
                    };
                    let pop: ServicePop = decode_canonical(&body).unwrap();
                    let role = ServiceRole::from_code(u16::try_from(pop.role).unwrap()).unwrap();
                    let msg = svc_pop_message(&td, &node, role, &lineage, pop.config_generation);
                    aws_lc_rs::signature::UnparsedPublicKey::new(
                        &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1,
                        &pop.public_key,
                    )
                    .verify(&msg, &pop.pop)
                    .expect("the role's proof verifies over the parameters' message");
                    let frame = match r.lock().unwrap().clone() {
                        Ok(d) => encode_frame(
                            Kind::ServiceDecision,
                            &ServiceDecisionReply { decision: d },
                        ),
                        Err(c) => c.frame(),
                    }
                    .unwrap();
                    // counted BEFORE the answer is written: the client returns as soon as it reads the frame, so a
                    // count after the write raced the test's `served()` read (train 012037Z: left 1, right 2)
                    n.fetch_add(1, Ordering::SeqCst);
                    let _ = write_frame(&mut s, &frame);
                }
            });
            Self {
                socket,
                reply,
                served,
                stop,
                thread: Some(thread),
            }
        }

        /// Answers `reply` from now on.
        pub(crate) fn set(&self, reply: Reply) {
            *self.reply.lock().unwrap() = reply;
        }

        /// How many exchanges reached their answer (counted before the answer is written, so a client that has read
        /// its answer always sees its exchange counted).
        pub(crate) fn served(&self) -> usize {
            self.served.load(Ordering::SeqCst)
        }
    }

    impl Drop for FakeAgent {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
            let _ = std::fs::remove_file(&self.socket);
        }
    }
}
