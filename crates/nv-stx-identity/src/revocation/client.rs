//! The consumer's feed client (SEAM-13 §3.16 rules 1 and 3, §3.17 `GetRevocationSnapshot` and `WatchRevocations`;
//! §3.3 item 8 r10/r11; S4.17 (a1)): one background thread that keeps a shared [`RevocationView`] current.
//!
//! **The restart read** (XO rulings D1-D3 of 9 Nov 2026: every consumer, at every process start). A consumer starts
//! with no installed feed, so its first snapshot is a majority read over the configured verifier members
//! ([`FeedVoter`]), never one member's word ([`super::quorum`]). Each pass asks every voter for a snapshot over that
//! voter's own session: its address, and a server check that names its node ([`svc_leaf_client_config`]). Each answer is
//! offered to the [`QuorumRead`]; its entries are enforced at once ([`RevocationView::enforce`]) while the view stays
//! stale. When a quorum of fresh answers is in, the read is installed ([`RevocationView::install_quorum`]). A pass that
//! does not complete is repeated after a bounded backoff ([`BACKOFF_MIN`]..[`BACKOFF_MAX`]). An answer announcing a
//! newer trust bundle keeps the read open (phase 1, fail closed). With one voter this is one snapshot from one
//! verifier, as before.
//!
//! **The running phase.** After the restart read, one session at a time, round-robin over the voters: a snapshot, then
//! the watch from the generation held, each message verified under every voter's key and applied in order (rule 1;
//! a snapshot below the held generation is refused). On any error the session is dropped and the next voter is tried
//! after the backoff. A reconnect is not a restart: the view keeps its generation.
//!
//! **Time.** Every age and every future-dating check uses the caller's clock ([`FeedClientConfig::now_ms`]), which is
//! SEAM-06 `QualifiedNow.upper` in production. A development bed has no trusted time and passes its named stand-in
//! (nv-stx-storage's `bed_system_clock`, SEAM-13 §3.15a's bed-only system clock); nothing here reads a clock itself.
//!
//! **What a consumer reads.** [`FeedClient::is_fresh`] is rule 3 (the age of the last applied message's
//! `issued_at_ms`, never its arrival); [`FeedClient::with_view`] gives the view to `RevocationView::verify_decision`.
//! A refused message changes nothing, so the view only ever holds verified state.
//!
//! **The watch** (WP-D3-17 L2b, [`super::watch`]). A second thread looks at the feed every `WATCH_TICK` and raises the
//! stale alert (a WARN per crossing, a reminder every minute); [`FeedClient::is_stale`] is the readiness reason's input,
//! [`FeedClient::age_seconds`] the gauge, and [`FeedClient::revision`] the per-Dispatch check's O(1) key. A stale feed is
//! never a refusal: the consumer keeps serving on unexpired admissions and every entry already applied.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use nv_stx_types::id::NodeId;
use rustls::pki_types::{CertificateDer, ServerName, TrustAnchor};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, ClientConnection, StreamOwned};

use super::RevocationView;
use super::quorum::{QuorumRead, Voter};
use super::watch::{Alarm, Health, WATCH_TICK};
use crate::decision::MemberKey;
use crate::keystore::ServiceKeyStore;
use crate::tls::mgmt::KeyStoreTlsKey;
use crate::tls::verifier_api::{VerifierServerCheck, verifier_api_client_config};
use crate::verifier_rpc::{
    FrameHeader, GetRevocationSnapshotRequest, HEADER_LEN, Message, WatchRevocationsRequest,
    decode_body, encode_frame,
};

/// The first reconnect delay.
pub const BACKOFF_MIN: Duration = Duration::from_millis(100);
/// The longest reconnect delay.
pub const BACKOFF_MAX: Duration = Duration::from_secs(5);
/// A watch that sends nothing (not even a heartbeat, every 15 s by default) for this long is dropped and reopened.
pub const READ_TIMEOUT: Duration = Duration::from_secs(60);
/// The connect and handshake deadline.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// The server name the client sends; the verifier's leaf is checked by its URI, never by a host name.
const SERVER_NAME: &str = "verifier.invalid";

/// One verifier member the consumer reads: a voter of the restart read (SEAM-13 §3.3 item 8, r11).
#[derive(Clone)]
pub struct FeedVoter {
    /// The member ID.
    pub member_id: [u8; 16],
    /// The node the member's `verifier` leaf names.
    pub node: NodeId,
    /// The member's own `verifier.api` address (SEAM-12 0x0040).
    pub addr: SocketAddr,
    /// Its uncompressed P-256 feed-signing public key.
    pub public_key: Vec<u8>,
    /// The client TLS configuration whose server check names `node` ([`svc_leaf_client_config`]).
    pub tls: Arc<ClientConfig>,
}

impl core::fmt::Debug for FeedVoter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FeedVoter")
            .field("node", &self.node)
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

/// What a [`FeedClient`] connects to and verifies against.
pub struct FeedClientConfig {
    /// The verifier members (n = their count; the quorum is ⌊n/2⌋ + 1), each named once with a distinct key.
    pub voters: Vec<FeedVoter>,
    /// The feed's trust domain.
    pub trust_domain: String,
    /// The feed's `cluster_id`.
    pub cluster_id: [u8; 16],
    /// The trust-bundle generation the voters come from; an answer announcing a higher one keeps the restart read open.
    pub bundle_generation: u64,
    /// `identity.feed.max_staleness_s`, in milliseconds: a restart-read answer older than this does not count.
    pub max_staleness_ms: u64,
    /// `identity.max_clock_skew_s`, in milliseconds: a message later than now plus this is refused (rule 3).
    pub max_skew_ms: u64,
    /// The consumer's time in Unix milliseconds (see the module note).
    pub now_ms: fn() -> u64,
}

impl core::fmt::Debug for FeedClientConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FeedClientConfig")
            .field("voters", &self.voters)
            .field("trust_domain", &self.trust_domain)
            .field("bundle_generation", &self.bundle_generation)
            .finish_non_exhaustive()
    }
}

/// The `verifier.api` client configuration for a consumer's own `svc` leaf (`chain`, leaf first, DER), whose key stays in
/// `store` under `key_name` (each handshake signature is a store `sign`, SEAM-13 INV-ID-14), checking the verifier's
/// leaf against `anchors` in `trust_domain` and naming `node`, the one member this session reads (r11). A consumer that
/// names no rustls type builds each [`FeedVoter::tls`] here.
///
/// # Errors
/// The key cannot be read from the store, or rustls refuses the configuration.
pub fn svc_leaf_client_config(
    store: Arc<dyn ServiceKeyStore + Send + Sync>,
    key_name: &str,
    chain: &[Vec<u8>],
    anchors: Vec<TrustAnchor<'static>>,
    trust_domain: &str,
    node: NodeId,
) -> Result<Arc<ClientConfig>, &'static str> {
    let key = KeyStoreTlsKey::new(store, key_name).map_err(|_| "service key")?;
    let certs = chain
        .iter()
        .map(|c| CertificateDer::from(c.clone()))
        .collect();
    let leaf = Arc::new(CertifiedKey::new(certs, Arc::new(key)));
    let check = VerifierServerCheck::for_node(anchors, trust_domain, node);
    verifier_api_client_config(leaf, check)
        .map(Arc::new)
        .map_err(|_| "verifier.api client configuration")
}

/// The view and what every apply records beside it ([`Health`]).
#[derive(Debug)]
struct Shared {
    view: Mutex<RevocationView>,
    health: Health,
}

impl Shared {
    /// Runs `f` on the locked view, then records its entry count (still under the lock, so the count never runs ahead of
    /// the entries a reader finds).
    fn update<R>(&self, f: impl FnOnce(&mut RevocationView) -> R) -> R {
        let mut v = self.view.lock().unwrap_or_else(PoisonError::into_inner);
        let r = f(&mut v);
        self.health.entries(v.entries().len());
        r
    }
}

/// A running feed client; dropping it stops its threads after their current step.
#[derive(Debug)]
pub struct FeedClient {
    shared: Arc<Shared>,
    stop: Arc<AtomicBool>,
    now_ms: fn() -> u64,
    max_staleness_ms: u64,
}

impl FeedClient {
    /// Starts the client thread, with no stale alert: a consumer whose own rule decides what a stale feed means
    /// (nv-stx-kms's `KmsAdmin` check). nv-stx-storage, nv-stx-lb and nv-stx-agent use [`FeedClient::spawn_alerting`].
    ///
    /// # Errors
    /// `InvalidInput` for no voter, more than `MAX_MEMBER_KEYS`, or a member or key named twice; otherwise the thread
    /// could not be started.
    pub fn spawn(cfg: FeedClientConfig) -> std::io::Result<FeedClient> {
        Self::start(cfg, false)
    }

    /// [`FeedClient::spawn`] plus the watch thread (WP-D3-17 L2b, operator ruling q122: the stale alert of
    /// [`super::watch`], its WARN and the gauge [`super::watch::FEED_AGE_METRIC`], whose registry row names exactly the
    /// services that alert: storage, the lb and the agent).
    ///
    /// # Errors
    /// As [`FeedClient::spawn`].
    pub fn spawn_alerting(cfg: FeedClientConfig) -> std::io::Result<FeedClient> {
        Self::start(cfg, true)
    }

    fn start(cfg: FeedClientConfig, alerting: bool) -> std::io::Result<FeedClient> {
        let read = quorum_read(&cfg)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
        let shared = Arc::new(Shared {
            view: Mutex::new(RevocationView::new(&cfg.trust_domain, cfg.cluster_id)),
            health: Health::default(),
        });
        let stop = Arc::new(AtomicBool::new(false));
        let (now_ms, max_staleness_ms) = (cfg.now_ms, cfg.max_staleness_ms);
        let client = FeedClient {
            shared: Arc::clone(&shared),
            stop: Arc::clone(&stop),
            now_ms,
            max_staleness_ms,
        };
        if alerting {
            let watcher = FeedClient {
                shared: Arc::clone(&shared),
                stop: Arc::clone(&stop),
                now_ms,
                max_staleness_ms,
            };
            std::thread::Builder::new()
                .name("revocation-feed-watch".into())
                .spawn(move || watch(&watcher))?;
        }
        let s = Arc::clone(&stop);
        std::thread::Builder::new()
            .name("revocation-feed".into())
            .spawn(move || run(&cfg, read, &shared, &s))?;
        Ok(client)
    }

    /// §3.16 rule 3: a snapshot is held and the last applied message is at most `max_staleness_ms` old, on the
    /// configured clock.
    pub fn is_fresh(&self, max_staleness_ms: u64) -> bool {
        let now = (self.now_ms)();
        self.with_view(|v| v.is_fresh(now, max_staleness_ms))
    }

    /// WP-D3-17 L2b: the feed is stale at the configured `identity.feed.max_staleness_s`, or holds no snapshot yet (a
    /// fresh start that has not read the feed is stale: alert and serve). An alert only, never a refusal.
    pub fn is_stale(&self) -> bool {
        !self.is_fresh(self.max_staleness_ms)
    }

    /// The configured `identity.feed.max_staleness_s`, in milliseconds.
    pub fn max_staleness_ms(&self) -> u64 {
        self.max_staleness_ms
    }

    /// The gauge [`super::watch::FEED_AGE_METRIC`]: whole seconds since the last applied snapshot or watch message, on
    /// the monotonic clock; `None` until the first (never a fake 0 or a huge value).
    pub fn age_seconds(&self) -> Option<u64> {
        self.shared
            .health
            .last_applied()
            .map(|(at, _)| at.elapsed().as_secs())
    }

    /// The generation the last applied snapshot or watch message left; `None` until the first.
    pub fn last_applied_seq(&self) -> Option<u64> {
        self.shared.health.last_applied().map(|(_, g)| g)
    }

    /// The applied set's revision (its entry count, which only grows): one atomic load, for
    /// [`super::watch::RevocationCheck`].
    pub fn revision(&self) -> u64 {
        self.shared.health.revision()
    }

    /// Runs `f` on the current view.
    pub fn with_view<R>(&self, f: impl FnOnce(&RevocationView) -> R) -> R {
        f(&self
            .shared
            .view
            .lock()
            .unwrap_or_else(PoisonError::into_inner))
    }
}

/// Unit-test support: a client with no thread, fed through the same apply path as the running one.
#[cfg(test)]
impl FeedClient {
    pub(crate) fn detached(
        trust_domain: &str,
        cluster_id: [u8; 16],
        max_staleness_ms: u64,
        now_ms: fn() -> u64,
    ) -> FeedClient {
        FeedClient {
            shared: Arc::new(Shared {
                view: Mutex::new(RevocationView::new(trust_domain, cluster_id)),
                health: Health::default(),
            }),
            stop: Arc::new(AtomicBool::new(true)),
            now_ms,
            max_staleness_ms,
        }
    }

    /// One message applied as the client thread applies it (the entry count, then the apply record).
    pub(crate) fn apply_for_test(
        &self,
        bytes: &[u8],
        keys: &[MemberKey<'_>],
    ) -> Result<u64, super::FeedError> {
        let now = (self.now_ms)();
        let g = self.shared.update(|v| v.apply_at(bytes, keys, now, 0))?;
        self.shared.health.applied(g);
        Ok(g)
    }

    /// The watch thread's own loop ([`watch`]) run on the calling thread for about `d`, then stopped, so a test's
    /// thread-scoped subscriber sees exactly what the watch thread logs (WP-D3-17 L2b coverage: the stale WARN).
    pub(crate) fn watch_here_for(&self, d: std::time::Duration) {
        self.stop.store(false, Ordering::Relaxed);
        let stop = Arc::clone(&self.stop);
        let timer = std::thread::spawn(move || {
            std::thread::sleep(d);
            stop.store(true, Ordering::Relaxed);
        });
        watch(self);
        let _ = timer.join();
    }
}

/// Consumer test support (WP-D3-17 L2b, the SEAM-19 key owner's condition (d): a consumer's unit test holds a revoked
/// peer against its real per-request check). Test tooling only: feature `bed-test-pki`, which only `[dev-dependencies]`
/// enable, so no product or bed binary has it.
#[cfg(any(test, feature = "bed-test-pki"))]
impl FeedClient {
    /// A client with no thread over an empty view (no snapshot: stale), as a consumer's test feed.
    pub fn test_detached(
        trust_domain: &str,
        cluster_id: [u8; 16],
        max_staleness_ms: u64,
        now_ms: fn() -> u64,
    ) -> FeedClient {
        FeedClient {
            shared: Arc::new(Shared {
                view: Mutex::new(RevocationView::new(trust_domain, cluster_id)),
                health: Health::default(),
            }),
            stop: Arc::new(AtomicBool::new(true)),
            now_ms,
            max_staleness_ms,
        }
    }

    /// `entries` enforced as a restart-read answer's are on receipt ([`RevocationView::enforce`], the entry count moving
    /// with them), on this client's view whether or not its thread runs: the test stand-in for a verified feed message.
    ///
    /// # Errors
    /// As [`RevocationView::enforce`].
    pub fn test_enforce(&self, entries: &[super::RevocationEntry]) -> Result<(), super::FeedError> {
        self.shared.update(|v| v.enforce(entries))
    }
}

/// The watch thread: every [`WATCH_TICK`], the stale alert's next step (module `watch`), until the client is dropped.
fn watch(c: &FeedClient) {
    let mut alarm = Alarm::default();
    while !c.stop.load(Ordering::Relaxed) {
        // SEAM-13 INV-ID-10: (L2b) a stale feed is an alert (WARN, readiness reason, gauge), never a refusal
        if let Some(e) = alarm.step(c.is_stale(), std::time::Instant::now()) {
            super::watch::log(
                e,
                c.age_seconds(),
                c.max_staleness_ms / 1000,
                c.last_applied_seq(),
            );
        }
        std::thread::sleep(WATCH_TICK);
    }
}

impl Drop for FeedClient {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn quorum_read(cfg: &FeedClientConfig) -> Result<QuorumRead, super::FeedError> {
    QuorumRead::new(
        cfg.voters
            .iter()
            .map(|v| Voter {
                member_id: v.member_id,
                public_key: v.public_key.clone(),
            })
            .collect(),
        &cfg.trust_domain,
        cfg.cluster_id,
        cfg.bundle_generation,
        cfg.max_staleness_ms,
        cfg.max_skew_ms,
    )
}

fn run(cfg: &FeedClientConfig, mut read: QuorumRead, view: &Shared, stop: &AtomicBool) {
    // SEAM-13 INV-ID-10: (r10) the first snapshot after a start is a majority read; until it completes the view
    // holds no generation, so rule 3 reads it as stale (L2b: an alert, never a refusal)
    let mut backoff = BACKOFF_MIN;
    'restart: loop {
        for (i, voter) in cfg.voters.iter().enumerate() {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            let answer = fetch_snapshot(voter).and_then(|bytes| {
                read.offer(i, &bytes, (cfg.now_ms)()).map_err(|e| {
                    tracing::warn!(voter = %voter.addr, reason = %e, "restart-read answer refused");
                    "answer refused"
                })
            });
            match answer {
                // SEAM-13 INV-ID-10: (r11) an answer's entries are enforced on receipt, before the quorum
                Ok(entries) => {
                    if let Err(e) = view.update(|v| v.enforce(&entries)) {
                        tracing::warn!(reason = %e, "restart-read entries not enforced");
                    }
                }
                Err(why) => {
                    tracing::warn!(voter = %voter.addr, reason = why, "restart-read answer missing");
                }
            }
            if let Some(q) = read.complete((cfg.now_ms)()) {
                match view.update(|v| v.install_quorum(&q)) {
                    Ok(g) => {
                        view.health.applied(g);
                        tracing::info!(
                            generation = g,
                            voters = read.voters(),
                            quorum = read.quorum(),
                            "revocation feed restart read complete"
                        );
                        break 'restart;
                    }
                    Err(e) => tracing::warn!(reason = %e, "restart read not installed"),
                }
            }
        }
        if let Some(g) = read.announced() {
            tracing::warn!(
                announced = g,
                configured = cfg.bundle_generation,
                "a verifier announces a newer trust bundle: the feed stays stale until its voters are configured"
            );
        }
        if stop.load(Ordering::Relaxed) {
            return;
        }
        std::thread::sleep(backoff);
        backoff = backoff.saturating_mul(2).min(BACKOFF_MAX);
    }
    let mut backoff = BACKOFF_MIN;
    let mut next = 0usize;
    while !stop.load(Ordering::Relaxed) {
        let Some(voter) = cfg.voters.get(next) else {
            return;
        };
        match session(cfg, voter, view, stop) {
            // a session that applied anything earns a fresh backoff
            Ok(()) => backoff = BACKOFF_MIN,
            Err(why) => {
                tracing::warn!(verifier = %voter.addr, reason = why, "revocation feed session ended");
            }
        }
        next = next
            .checked_add(1)
            .filter(|n| *n < cfg.voters.len())
            .unwrap_or(0);
        if stop.load(Ordering::Relaxed) {
            return;
        }
        std::thread::sleep(backoff);
        backoff = backoff.saturating_mul(2).min(BACKOFF_MAX);
    }
}

type Tls = StreamOwned<ClientConnection, TcpStream>;

/// A session to `voter`'s own endpoint, under its node-bound server check.
fn connect(voter: &FeedVoter) -> Result<Tls, &'static str> {
    let tcp = TcpStream::connect_timeout(&voter.addr, CONNECT_TIMEOUT).map_err(|_| "connect")?;
    tcp.set_read_timeout(Some(CONNECT_TIMEOUT))
        .map_err(|_| "socket")?;
    tcp.set_write_timeout(Some(CONNECT_TIMEOUT))
        .map_err(|_| "socket")?;
    // every request is one small write after the handshake: with Nagle on, the first one on each new session waited
    // ~41 ms on loopback (x86 and arm64, measured on the feed client and the agent's VerifierSession, 19 Nov 2026);
    // the client's own TCP_NODELAY alone removes it, the server's does not
    tcp.set_nodelay(true).map_err(|_| "socket")?;
    let name = ServerName::try_from(SERVER_NAME).map_err(|_| "server name")?;
    let conn = ClientConnection::new(Arc::clone(&voter.tls), name).map_err(|_| "tls")?;
    Ok(StreamOwned::new(conn, tcp))
}

/// One request session on a verifier member's `verifier.api`, over the feed's own dial ([`FeedVoter`]: the member's
/// address and the node-bound server check of [`svc_leaf_client_config`]), for a consumer's request-response calls
/// (WP-D3-17 L1: the agent's `OpenChallenge` and `SubmitEvidence` with its `MK`). Each call carries the next request id
/// and must be answered under it; the connect and every read and write are bounded by [`CONNECT_TIMEOUT`].
pub struct VerifierSession {
    s: Tls,
    next: u64,
}

impl core::fmt::Debug for VerifierSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VerifierSession")
            .field("next", &self.next)
            .finish_non_exhaustive()
    }
}

impl VerifierSession {
    /// A session to `voter`, its handshake complete.
    ///
    /// # Errors
    /// The connect, the TLS setup or the handshake failed (a static reason, never peer bytes).
    pub fn connect(voter: &FeedVoter) -> Result<VerifierSession, &'static str> {
        let mut s = connect(voter)?;
        while s.conn.is_handshaking() {
            s.conn.complete_io(&mut s.sock).map_err(|_| "handshake")?;
        }
        Ok(VerifierSession { s, next: 1 })
    }

    /// Sends `m` and reads its answer.
    ///
    /// # Errors
    /// A write, read or frame failure, or an answer under another request id.
    pub fn call(&mut self, m: &Message) -> Result<Message, &'static str> {
        let id = self.next;
        self.next = id.checked_add(1).ok_or("request id")?;
        send(&mut self.s, id, m)?;
        recv(&mut self.s, id)
    }
}

/// One restart-read answer: `voter`'s snapshot bytes, over its own session.
fn fetch_snapshot(voter: &FeedVoter) -> Result<Vec<u8>, &'static str> {
    let mut s = connect(voter)?;
    send(
        &mut s,
        1,
        &Message::GetRevocationSnapshot(GetRevocationSnapshotRequest {}),
    )?;
    match recv(&mut s, 1)? {
        Message::RevocationFeed(f) => Ok(f.feed),
        _ => Err("not a feed message"),
    }
}

/// One running-phase session: a snapshot, then the watch stream until it fails. `Ok` when at least the snapshot
/// applied.
fn session(
    cfg: &FeedClientConfig,
    voter: &FeedVoter,
    view: &Shared,
    stop: &AtomicBool,
) -> Result<(), &'static str> {
    let mut s = connect(voter)?;
    send(
        &mut s,
        1,
        &Message::GetRevocationSnapshot(GetRevocationSnapshotRequest {}),
    )?;
    let held = apply(cfg, view, &recv(&mut s, 1)?)?;
    s.sock
        .set_read_timeout(Some(READ_TIMEOUT))
        .map_err(|_| "socket")?;
    send(
        &mut s,
        2,
        &Message::WatchRevocations(WatchRevocationsRequest {
            from_generation: held,
        }),
    )?;
    loop {
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        // SEAM-13 INV-ID-10: §3.16 rule 1, every delta and heartbeat is verified and applied in order
        if apply(cfg, view, &recv(&mut s, 2)?).is_err() {
            return Err("feed message refused");
        }
    }
}

fn send(s: &mut Tls, id: u64, m: &Message) -> Result<(), &'static str> {
    let f = encode_frame(id, m).map_err(|_| "encode")?;
    s.write_all(&f).map_err(|_| "write")?;
    s.flush().map_err(|_| "write")
}

fn recv(s: &mut Tls, id: u64) -> Result<Message, &'static str> {
    let mut head = [0u8; HEADER_LEN];
    s.read_exact(&mut head).map_err(|_| "read")?;
    let h = FrameHeader::decode(&head).map_err(|_| "frame header")?;
    if h.request_id != id {
        return Err("frame for another request");
    }
    // the header bounded body_len before this allocation
    let mut body = vec![0u8; usize::try_from(h.body_len).map_err(|_| "frame")?];
    s.read_exact(&mut body).map_err(|_| "read")?;
    decode_body(&h, &body).map_err(|_| "frame body")
}

/// Verify and apply one 0x08 message at the configured time; the generation now held.
fn apply(cfg: &FeedClientConfig, view: &Shared, m: &Message) -> Result<u64, &'static str> {
    let Message::RevocationFeed(f) = m else {
        return Err("not a feed message");
    };
    let keys: Vec<MemberKey<'_>> = cfg
        .voters
        .iter()
        .map(|k| MemberKey {
            member_id: k.member_id,
            public_key: &k.public_key,
        })
        .collect();
    let now = (cfg.now_ms)();
    let g = view
        .update(|v| v.apply_at(&f.feed, &keys, now, cfg.max_skew_ms))
        .map_err(|e| {
            tracing::warn!(reason = %e, "revocation feed message refused");
            "feed message refused"
        })?;
    view.health.applied(g);
    Ok(g)
}

#[cfg(test)]
mod nodelay_tests {
    use super::*;

    /// The one dial every verifier client takes (the feed's restart read and session, the agent's `VerifierSession`)
    /// leaves its socket with TCP_NODELAY set, so a refactor cannot silently bring back the ~41 ms first-request stall.
    #[test]
    fn connect_sets_tcp_nodelay_on_the_verifier_socket() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let tls = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
        let voter = FeedVoter {
            member_id: [0x11; 16],
            node: NodeId::from_bytes([0x22; 16]).unwrap(),
            addr: listener.local_addr().unwrap(),
            public_key: Vec::new(),
            tls: Arc::new(tls),
        };
        let s = connect(&voter).unwrap();
        assert!(
            s.sock.nodelay().unwrap(),
            "the verifier client's socket has TCP_NODELAY"
        );
    }
}
