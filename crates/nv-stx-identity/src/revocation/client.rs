//! The consumer's feed client (SEAM-13 §3.16 rules 1 and 3, §3.17 `GetRevocationSnapshot` and `WatchRevocations`;
//! S4.17 (a1), XO ruling (2)): one background thread holding one `verifier.api` session at a time. It takes a snapshot,
//! then watches from the generation it holds, applying each verified message to a shared [`RevocationView`]; on any
//! error it drops the session and reconnects after a bounded backoff ([`BACKOFF_MIN`]..[`BACKOFF_MAX`]).
//!
//! **Time.** Every age and every future-dating check uses the caller's clock ([`FeedClientConfig::now_ms`]), which is
//! SEAM-06 `QualifiedNow.upper` in production. A development bed has no trusted time and passes its named stand-in
//! (nv-stx-storage's `bed_system_clock`, SEAM-13 §3.15a's bed-only system clock); nothing here reads a clock itself.
//!
//! **What a consumer reads.** [`FeedClient::is_fresh`] is rule 3 (the age of the last applied message's
//! `issued_at_ms`, never its arrival); [`FeedClient::with_view`] gives the view to `RevocationView::verify_decision`.
//! A refused message changes nothing and ends the session, so the view only ever holds verified state.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rustls::pki_types::{CertificateDer, ServerName, TrustAnchor};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, ClientConnection, StreamOwned};

use super::RevocationView;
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

/// One verifier member key the feed is verified against.
#[derive(Clone, Debug)]
pub struct FeedMember {
    /// The member ID.
    pub member_id: [u8; 16],
    /// Its uncompressed P-256 public key.
    pub public_key: Vec<u8>,
}

/// What a [`FeedClient`] connects to and verifies against.
pub struct FeedClientConfig {
    /// The verifier's `verifier.api` address (SEAM-12 0x0040).
    pub verifier: SocketAddr,
    /// The client TLS configuration (`tls::verifier_api::verifier_api_client_config` with the consumer's `svc` leaf).
    pub tls: Arc<ClientConfig>,
    /// The verifier members the feed may be signed by.
    pub members: Vec<FeedMember>,
    /// The feed's trust domain.
    pub trust_domain: String,
    /// The feed's `cluster_id`.
    pub cluster_id: [u8; 16],
    /// `identity.max_clock_skew_s`, in milliseconds: a message later than now plus this is refused (rule 3).
    pub max_skew_ms: u64,
    /// The consumer's time in Unix milliseconds (see the module note).
    pub now_ms: fn() -> u64,
}

impl core::fmt::Debug for FeedClientConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FeedClientConfig")
            .field("verifier", &self.verifier)
            .field("members", &self.members.len())
            .field("trust_domain", &self.trust_domain)
            .finish_non_exhaustive()
    }
}

/// The `verifier.api` client configuration for a consumer's own `svc` leaf (`chain`, leaf first, DER), whose key stays in
/// `store` under `key_name` (each handshake signature is a store `sign`, SEAM-13 INV-ID-14), checking the verifier's
/// leaf against `anchors` in `trust_domain`. A consumer that names no rustls type builds its [`FeedClientConfig`] here.
///
/// # Errors
/// The key cannot be read from the store, or rustls refuses the configuration.
pub fn svc_leaf_client_config(
    store: Arc<dyn ServiceKeyStore + Send + Sync>,
    key_name: &str,
    chain: &[Vec<u8>],
    anchors: Vec<TrustAnchor<'static>>,
    trust_domain: &str,
) -> Result<Arc<ClientConfig>, &'static str> {
    let key = KeyStoreTlsKey::new(store, key_name).map_err(|_| "service key")?;
    let certs = chain
        .iter()
        .map(|c| CertificateDer::from(c.clone()))
        .collect();
    let leaf = Arc::new(CertifiedKey::new(certs, Arc::new(key)));
    let check = VerifierServerCheck::new(anchors, trust_domain);
    verifier_api_client_config(leaf, check)
        .map(Arc::new)
        .map_err(|_| "verifier.api client configuration")
}

/// A running feed client; dropping it stops the thread after its current read.
#[derive(Debug)]
pub struct FeedClient {
    view: Arc<Mutex<RevocationView>>,
    stop: Arc<AtomicBool>,
    now_ms: fn() -> u64,
}

impl FeedClient {
    /// Starts the client thread.
    ///
    /// # Errors
    /// The thread could not be started.
    pub fn spawn(cfg: FeedClientConfig) -> std::io::Result<FeedClient> {
        let view = Arc::new(Mutex::new(RevocationView::new(
            &cfg.trust_domain,
            cfg.cluster_id,
        )));
        let stop = Arc::new(AtomicBool::new(false));
        let now_ms = cfg.now_ms;
        let (v, s) = (Arc::clone(&view), Arc::clone(&stop));
        std::thread::Builder::new()
            .name("revocation-feed".into())
            .spawn(move || run(&cfg, &v, &s))?;
        Ok(FeedClient { view, stop, now_ms })
    }

    /// §3.16 rule 3: a snapshot is held and the last applied message is at most `max_staleness_ms` old, on the
    /// configured clock.
    pub fn is_fresh(&self, max_staleness_ms: u64) -> bool {
        let now = (self.now_ms)();
        self.view
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_fresh(now, max_staleness_ms)
    }

    /// Runs `f` on the current view.
    pub fn with_view<R>(&self, f: impl FnOnce(&RevocationView) -> R) -> R {
        f(&self.view.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

impl Drop for FeedClient {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn run(cfg: &FeedClientConfig, view: &Mutex<RevocationView>, stop: &AtomicBool) {
    let mut backoff = BACKOFF_MIN;
    while !stop.load(Ordering::Relaxed) {
        match session(cfg, view, stop) {
            // a session that applied anything earns a fresh backoff
            Ok(()) => backoff = BACKOFF_MIN,
            Err(why) => {
                tracing::warn!(verifier = %cfg.verifier, reason = why, "revocation feed session ended");
            }
        }
        if stop.load(Ordering::Relaxed) {
            return;
        }
        std::thread::sleep(backoff);
        backoff = backoff.saturating_mul(2).min(BACKOFF_MAX);
    }
}

type Tls = StreamOwned<ClientConnection, TcpStream>;

/// One session: a snapshot, then the watch stream until it fails. `Ok` when at least the snapshot applied.
fn session(
    cfg: &FeedClientConfig,
    view: &Mutex<RevocationView>,
    stop: &AtomicBool,
) -> Result<(), &'static str> {
    let tcp = TcpStream::connect_timeout(&cfg.verifier, CONNECT_TIMEOUT).map_err(|_| "connect")?;
    tcp.set_read_timeout(Some(CONNECT_TIMEOUT))
        .map_err(|_| "socket")?;
    tcp.set_write_timeout(Some(CONNECT_TIMEOUT))
        .map_err(|_| "socket")?;
    let name = ServerName::try_from(SERVER_NAME).map_err(|_| "server name")?;
    let conn = ClientConnection::new(Arc::clone(&cfg.tls), name).map_err(|_| "tls")?;
    let mut s = StreamOwned::new(conn, tcp);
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
fn apply(
    cfg: &FeedClientConfig,
    view: &Mutex<RevocationView>,
    m: &Message,
) -> Result<u64, &'static str> {
    let Message::RevocationFeed(f) = m else {
        return Err("not a feed message");
    };
    let keys: Vec<MemberKey<'_>> = cfg
        .members
        .iter()
        .map(|k| MemberKey {
            member_id: k.member_id,
            public_key: &k.public_key,
        })
        .collect();
    let now = (cfg.now_ms)();
    view.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .apply_at(&f.feed, &keys, now, cfg.max_skew_ms)
        .map_err(|e| {
            tracing::warn!(reason = %e, "revocation feed message refused");
            "feed message refused"
        })
}
