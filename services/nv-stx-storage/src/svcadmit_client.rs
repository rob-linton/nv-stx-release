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

/// S4.18 F1 R10a: what one development probe of the agent gave. It never carries the nonce.
#[cfg_attr(not(feature = "data-path"), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DevProbe {
    /// The `nvstx-agent` account served a canonical `Nonce` naming storage's own node and a `dev-*` trust domain.
    Development,
    /// Nothing listens on the socket.
    NoAgent,
    /// The `nvstx-agent` account's uid could not be resolved (absent, ambiguous, malformed, reserved or unreadable).
    NoAgentAccount,
    /// `SO_PEERCRED` failed, or the process on the socket is not the `nvstx-agent` account.
    NotTheAgent,
    /// The agent refused, with this code (outside development: `ID_DEVELOPMENT_MODE_FORBIDDEN`).
    Refused(RefusalCode),
    /// The nonce names another node than storage's own.
    OtherNode,
    /// The exchange failed or the answer was not a canonical, well-formed `Nonce` with a `dev-*` trust domain.
    Failed(&'static str),
}

/// S4.18 F1 R10a (the XO's approval, nv-stx7 for SEAM-13, nv-stx3's row, 21 November 2026): whether the agent on
/// `socket` says the node is in development now. Storage sends ONLY `Kind::NonceRequest` and never an `IssueRequest`:
/// it asks for nothing to be issued, drops the nonce unread and never logs it. Before a byte is written, the
/// `SO_PEERCRED` uid of the connected socket must be `agent_uid`, the `nvstx-agent` account's uid resolved by the caller
/// at check time (`None`: refused, never a default). The answer must be a canonical `Kind::Nonce` whose node is
/// `own_node` (storage's own, from its identity, never from the reply) and whose trust domain is `dev-*`. Anything else
/// (no socket, a refusal frame, a timeout of [`IO_TIMEOUT`], a malformed frame) is not development.
#[cfg_attr(not(feature = "data-path"), allow(dead_code))]
pub(crate) fn probe_development(
    socket: &Path,
    own_node: &nv_stx_types::id::NodeId,
    agent_uid: Option<u32>,
) -> DevProbe {
    use nv_stx_identity::svcadmit::{
        Kind, MAX_REPLY_BODY, NonceReply, NonceRequest, ReadError, RefusalBody, decode_canonical,
        encode_frame, read_frame, write_frame,
    };
    let Some(agent_uid) = agent_uid else {
        return DevProbe::NoAgentAccount;
    };
    let Ok(mut s) = UnixStream::connect(socket) else {
        return DevProbe::NoAgent;
    };
    if s.set_read_timeout(Some(IO_TIMEOUT)).is_err()
        || s.set_write_timeout(Some(IO_TIMEOUT)).is_err()
    {
        return DevProbe::Failed("socket timeouts");
    }
    // SEAM-12 INV-NET-39: the replier is the kernel's SO_PEERCRED of this connection, judged before a byte is written
    // or read; root on the host can fake it (accepted for this dev-only, dist-refused feature, the XO)
    match rustix::net::sockopt::socket_peercred(&s) {
        Ok(c) if c.uid.as_raw() == agent_uid => {}
        Ok(_) | Err(_) => return DevProbe::NotTheAgent,
    }
    let Some(ask) = encode_frame(Kind::NonceRequest, &NonceRequest {}) else {
        return DevProbe::Failed("the request did not encode");
    };
    if write_frame(&mut s, &ask).is_err() {
        return DevProbe::Failed("the request was not written");
    }
    let (kind, body) = match read_frame(&mut s, &[Kind::Nonce, Kind::Refusal], MAX_REPLY_BODY) {
        Ok(f) => f,
        Err(ReadError::Closed) => return DevProbe::Failed("the exchange ended"),
        Err(ReadError::Malformed) => return DevProbe::Failed("a malformed frame"),
    };
    if kind == Kind::Refusal {
        return decode_canonical::<RefusalBody>(&body)
            .and_then(|r| RefusalCode::from_name(&r.code))
            .map_or(DevProbe::Failed("a malformed refusal"), DevProbe::Refused);
    }
    // the grant checks the nonce's length, the dev-* trust domain and the node's text; the nonce is dropped with it
    let Some(grant) = decode_canonical::<NonceReply>(&body).and_then(|n| n.grant()) else {
        return DevProbe::Failed("not a canonical nonce with a dev-* trust domain");
    };
    // SEAM-13 INV-ID-17: development only under a dev-* root (checked again here, not only inside the grant)
    if !nv_stx_identity::names::is_dev_trust_domain(&grant.trust_domain) {
        return DevProbe::Failed("not a dev-* trust domain");
    }
    // SEAM-13 INV-ID-44: never another node's answer
    if grant.node != *own_node {
        return DevProbe::OtherNode;
    }
    DevProbe::Development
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

/// S4.18 F1 R10a: the development probe against a stand-in agent that records every byte storage writes.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) mod probe_tests {
    use std::io::Read as _;
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};

    use nv_stx_identity::svcadmit::{Kind, NonceReply, NonceRequest, RefusalCode, encode_frame};
    use nv_stx_types::id::NodeId;

    use super::{DevProbe, probe_development};

    /// The trust domain and nodes the stand-in names.
    pub(crate) const DEV_TD: &str = "dev-0123456789abcdef";
    pub(crate) const NODE: [u8; 16] = [0x3A; 16];
    const OTHER_NODE: [u8; 16] = [0x3B; 16];

    /// This test process's uid: the stand-in's `SO_PEERCRED` uid.
    pub(crate) fn own_uid() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    /// A stand-in agent on a fresh socket: it answers `reply` to the first frame and records everything the client
    /// wrote until it closed.
    pub(crate) struct NonceAgent {
        pub(crate) socket: PathBuf,
        pub(crate) received: Arc<Mutex<Vec<u8>>>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl NonceAgent {
        pub(crate) fn start(dir: &Path, name: &str, reply: Vec<u8>) -> Self {
            std::fs::create_dir_all(dir).unwrap();
            let socket = dir.join(name);
            let _ = std::fs::remove_file(&socket);
            let l = UnixListener::bind(&socket).unwrap();
            let received = Arc::new(Mutex::new(Vec::new()));
            let r = Arc::clone(&received);
            let thread = std::thread::spawn(move || {
                let Ok((mut s, _)) = l.accept() else {
                    return;
                };
                s.set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut head = [0u8; nv_stx_identity::svcadmit::HEADER_LEN];
                if s.read_exact(&mut head).is_err() {
                    return;
                }
                r.lock().unwrap().extend_from_slice(&head);
                let len = usize::from(u16::from_be_bytes([head[6], head[7]]));
                let mut body = vec![0u8; len];
                s.read_exact(&mut body).unwrap();
                r.lock().unwrap().extend_from_slice(&body);
                let _ = std::io::Write::write_all(&mut s, &reply);
                // everything the client writes after the answer, until it closes
                let mut rest = Vec::new();
                let _ = s.read_to_end(&mut rest);
                r.lock().unwrap().extend_from_slice(&rest);
            });
            Self {
                socket,
                received,
                thread: Some(thread),
            }
        }

        /// Everything the client wrote, once it closed.
        pub(crate) fn finish(mut self) -> Vec<u8> {
            if let Some(t) = self.thread.take() {
                t.join().unwrap();
            }
            let _ = std::fs::remove_file(&self.socket);
            self.received.lock().unwrap().clone()
        }
    }

    /// A canonical `Nonce` for `td` and `node`.
    pub(crate) fn nonce_frame(td: &str, node: [u8; 16]) -> Vec<u8> {
        encode_frame(
            Kind::Nonce,
            &NonceReply::new(&[0x5A; 32], td, &NodeId::from_bytes(node).unwrap()),
        )
        .unwrap()
    }

    fn dir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("nvstx-s418-probe-{}-{tag}", std::process::id()))
    }

    fn node() -> NodeId {
        NodeId::from_bytes(NODE).unwrap()
    }

    /// The one frame storage may write: an empty `NonceRequest`.
    fn nonce_request() -> Vec<u8> {
        encode_frame(Kind::NonceRequest, &NonceRequest {}).unwrap()
    }

    /// ALLOW: the agent's uid serves a canonical Nonce naming storage's node in a dev-* domain: development. And
    /// storage wrote exactly one `NonceRequest` frame, so no `IssueRequest` (nor any other frame) was ever written.
    #[test]
    fn s418_f1_probe_allow_the_agent_uid_serving_this_nodes_dev_nonce() {
        let d = dir("allow");
        let a = NonceAgent::start(&d, "svcadmit.sock", nonce_frame(DEV_TD, NODE));
        assert_eq!(
            probe_development(&a.socket, &node(), Some(own_uid())),
            DevProbe::Development
        );
        let wrote = a.finish();
        assert_eq!(
            wrote,
            nonce_request(),
            "storage wrote more than one NonceRequest"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// DENY, one input each: no socket; no agent account (no uid resolved); the replier is another uid (and storage
    /// then writes nothing at all); a refusal frame; another node; a production trust domain; a malformed frame. In every
    /// case storage never writes an `IssueRequest`.
    #[test]
    fn s418_f1_probe_deny_absent_socket_refusal_other_uid_other_node_and_malformed() {
        let d = dir("deny");
        std::fs::create_dir_all(&d).unwrap();
        assert_eq!(
            probe_development(&d.join("absent.sock"), &node(), Some(own_uid())),
            DevProbe::NoAgent
        );
        let a = NonceAgent::start(&d, "noaccount.sock", nonce_frame(DEV_TD, NODE));
        assert_eq!(
            probe_development(&a.socket, &node(), None),
            DevProbe::NoAgentAccount
        );
        drop(std::os::unix::net::UnixStream::connect(&a.socket));
        assert!(a.finish().is_empty());
        // a valid-looking nonce from a process that is not the agent's account: refused before a byte is written
        let a = NonceAgent::start(&d, "otheruid.sock", nonce_frame(DEV_TD, NODE));
        assert_eq!(
            probe_development(&a.socket, &node(), Some(own_uid().wrapping_add(1))),
            DevProbe::NotTheAgent
        );
        assert!(
            a.finish().is_empty(),
            "storage wrote to a replier that is not the agent"
        );
        let cases: [(&str, Vec<u8>, DevProbe); 4] = [
            (
                "refusal",
                RefusalCode::DevelopmentModeForbidden.frame().unwrap(),
                DevProbe::Refused(RefusalCode::DevelopmentModeForbidden),
            ),
            (
                "othernode",
                nonce_frame(DEV_TD, OTHER_NODE),
                DevProbe::OtherNode,
            ),
            (
                "prod",
                nonce_frame("prod", NODE),
                DevProbe::Failed("not a canonical nonce with a dev-* trust domain"),
            ),
            (
                "malformed",
                b"NVSA\x01\x02\x00\x02\xff\xff".to_vec(),
                DevProbe::Failed("not a canonical nonce with a dev-* trust domain"),
            ),
        ];
        for (tag, reply, want) in cases {
            let a = NonceAgent::start(&d, &format!("{tag}.sock"), reply);
            assert_eq!(
                probe_development(&a.socket, &node(), Some(own_uid())),
                want,
                "{tag}"
            );
            assert_eq!(
                a.finish(),
                nonce_request(),
                "{tag}: more than one NonceRequest"
            );
        }
        let _ = std::fs::remove_dir_all(&d);
    }
}
