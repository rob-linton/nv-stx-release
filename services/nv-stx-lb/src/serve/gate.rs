//! The interim pre-authentication gate of `lb.s3` (plan P5-3d-0 "Pre-authentication bounds"; §4 M1, §6 M13), until
//! nv-stx-net's `PreAuthGate` (SEAM-12 §3.7, `preauth.rs`, not built). The values are SEAM-07 §3.3's, the S3 listener's
//! owner (the SEAM-12 §3.7 `s3` row restates them). The gate takes no `nv-stx-admission` type (SEAM-01 OD-WS-19 (a)):
//! its source key has SEAM-21's `SourceKey` form (IPv4 /32, IPv6 /64; OD-ADM-16).
//!
//! It bounds, per connection, from accept to close: the aggregate and per-source connection counts, the handshakes in
//! flight (with a bounded queue), and the handshake, head, response and drain deadlines. Not built here: the per-source
//! handshake rate (100/s, burst 200), which needs a time-decayed table that outlives the connections (§6 M13).

use std::collections::HashMap;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::held::HELD_BELOW;

/// The default per-source connection cap of `lb.s3` (calibrated 12 November 2026; SEAM-07 §3.3 had 256, [PROPOSED]
/// "calibrated in M0"). One MLPerf DLIO client drives 256 sockets per simulated accelerator (64 in flight × 4 read
/// threads), and 256 refused the 257th connection of one client host (the S6.29 run: 300 TLS connects, 256 accepted,
/// 44 reset). 4,096 lets one host drive 16 accelerators and stays under the 8,192 aggregate cap.
pub(crate) const DEFAULT_PER_SOURCE: usize = 4_096;

/// The bounds of one `lb.s3` listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Limits {
    /// Unauthenticated connections, aggregate (SEAM-07 §3.3: 8,192).
    pub(crate) connections: usize,
    /// Unauthenticated connections per source: [`DEFAULT_PER_SOURCE`], or the configured
    /// `net.listeners.lb_s3.max_connections_per_source` (never above `connections`).
    pub(crate) per_source: usize,
    /// TLS handshakes in flight (SEAM-07 §3.3: 2 × CPU cores reserved for TLS).
    pub(crate) handshakes: usize,
    /// Connections waiting for a handshake permit before refusal (SEAM-07 §3.3: a queue of up to 1,024).
    pub(crate) handshake_queue: usize,
    /// The TLS handshake deadline from accept, the wait for a permit included (SEAM-07 §3.3: 10 s).
    pub(crate) handshake: Duration,
    /// The request-head deadline from the end of the handshake (SEAM-07 §3.3: 30 s).
    pub(crate) head: Duration,
    /// Writing the response and the TLS close.
    pub(crate) respond: Duration,
    /// The post-response drain: at most this long ...
    pub(crate) drain: Duration,
    /// ... and at most this many bytes.
    pub(crate) drain_bytes: usize,
    /// What rustls may hold during the handshake and the head read stays below this (SEAM-07 §3.3 "rustls
    /// receive-buffer use before the SigV4 verdict", 0.5: [`HELD_BELOW`]). Internal, not a configuration key; the
    /// wiring tests lower it.
    pub(crate) held_below: usize,
    /// (P5-3d-2) A keep-alive connection's wait between a complete response and the next request's first byte, then
    /// close (SEAM-07 §3.3 "Idle keep-alive between requests": 60 s).
    pub(crate) idle: Duration,
    /// (P5-3d-2) The requests one connection serves before it closes (SEAM-07 §3.3 "Requests per connection": 10,000).
    /// It was 100: a c32 64 KiB GET then closed every connection after 100 requests, each new one paying a full TLS
    /// handshake (b1, 7 November 2026: 452 connections against MinIO's 32). The cap still rotates a client's
    /// connections across lb members now and then, at one handshake per 10,000 requests.
    pub(crate) requests_per_connection: usize,
}

impl Limits {
    /// SEAM-07 §3.3's S3 listener values (per member; [PROPOSED] there, calibrated in M0).
    pub(crate) fn s3() -> Limits {
        let cores = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
        Limits {
            connections: 8_192,
            per_source: DEFAULT_PER_SOURCE,
            handshakes: cores.saturating_mul(2),
            handshake_queue: 1_024,
            handshake: Duration::from_secs(10),
            head: Duration::from_secs(30),
            respond: Duration::from_secs(10),
            drain: Duration::from_secs(2),
            drain_bytes: 256 * 1024,
            held_below: HELD_BELOW,
            idle: Duration::from_secs(60),
            requests_per_connection: 10_000,
        }
    }
}

impl Limits {
    /// S5.8 slice 4: SEAM-12 §3.7's `probe` class (`lb.readiness`): 64 connections, 8 per source, 16 handshakes in
    /// flight, 5 s handshake and first byte (the head), one request per connection. The queue for a handshake permit is
    /// bounded by the connection cap. Not built here: the per-source handshake limit (4), as for `lb.s3`.
    pub(crate) fn probe() -> Limits {
        Limits {
            connections: 64,
            per_source: 8,
            handshakes: 16,
            handshake_queue: 64,
            handshake: Duration::from_secs(5),
            head: Duration::from_secs(5),
            respond: Duration::from_secs(5),
            drain: Duration::from_secs(1),
            drain_bytes: 4 * 1024,
            held_below: HELD_BELOW,
            idle: Duration::from_secs(30),
            requests_per_connection: 1,
        }
    }

    /// These limits with the configured per-source cap, if any (`net.listeners.lb_s3.max_connections_per_source`; the
    /// configuration refuses 0 and anything above the aggregate cap).
    pub(crate) fn with_per_source(self, per_source: Option<usize>) -> Limits {
        Limits {
            per_source: per_source.map_or(self.per_source, |n| n.min(self.connections)),
            ..self
        }
    }
}

impl Default for Limits {
    fn default() -> Limits {
        Limits::s3()
    }
}

/// The per-source key: SEAM-21 `SourceKey`'s TCP forms (an IPv4 address; an IPv6 /64), an IPv4-mapped IPv6 address
/// counted as IPv4.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum SourceKey {
    /// An IPv4 /32.
    V4([u8; 4]),
    /// An IPv6 /64.
    V6Prefix64([u8; 8]),
}

impl SourceKey {
    /// The key of a peer address.
    pub(crate) fn of(ip: IpAddr) -> SourceKey {
        match ip.to_canonical() {
            IpAddr::V4(a) => SourceKey::V4(a.octets()),
            IpAddr::V6(a) => {
                let [a0, a1, a2, a3, a4, a5, a6, a7, ..] = a.octets();
                SourceKey::V6Prefix64([a0, a1, a2, a3, a4, a5, a6, a7])
            }
        }
    }
}

/// Why the gate refused a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The aggregate connection budget is spent.
    Connections,
    /// This source's connection budget is spent.
    PerSource,
    /// The handshake queue is full.
    HandshakeQueue,
}

#[derive(Default)]
struct State {
    total: usize,
    sources: HashMap<SourceKey, usize>,
}

/// The gate: connection counts behind a lock (taken only at accept and close, never across an await), and the handshake
/// permits.
pub(crate) struct Gate {
    limits: Limits,
    state: Mutex<State>,
    handshakes: Arc<Semaphore>,
    waiting: AtomicUsize,
}

/// One admitted connection; dropping it releases its counts.
pub(crate) struct ConnPermit {
    gate: Arc<Gate>,
    key: SourceKey,
}

impl Drop for ConnPermit {
    fn drop(&mut self) {
        let mut s = self
            .gate
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        s.total = s.total.saturating_sub(1);
        if let Some(n) = s.sources.get_mut(&self.key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                s.sources.remove(&self.key);
            }
        }
    }
}

/// Counts one waiter for a handshake permit while it is alive (a timed-out wait is dropped, and uncounted, too).
struct Waiting<'a>(&'a AtomicUsize);

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Gate {
    /// A gate with `limits`.
    pub(crate) fn new(limits: Limits) -> Arc<Gate> {
        Arc::new(Gate {
            limits,
            state: Mutex::new(State::default()),
            handshakes: Arc::new(Semaphore::new(limits.handshakes)),
            waiting: AtomicUsize::new(0),
        })
    }

    /// Admits a connection from `ip`, or refuses it.
    ///
    /// # Errors
    /// [`Refusal::Connections`] or [`Refusal::PerSource`] when the budget is spent.
    pub(crate) fn admit(self: &Arc<Self>, ip: IpAddr) -> Result<ConnPermit, Refusal> {
        let key = SourceKey::of(ip);
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        // SEAM-12 INV-NET-18: interim lb-local gate: bounded connections in aggregate and per source (SEAM-07 §3.3)
        if s.total >= self.limits.connections {
            return Err(Refusal::Connections);
        }
        let n = s.sources.get(&key).copied().unwrap_or(0);
        if n >= self.limits.per_source {
            return Err(Refusal::PerSource);
        }
        // the table holds only sources with a live connection, so it never outgrows the aggregate cap
        s.total = s.total.saturating_add(1);
        s.sources.insert(key, n.saturating_add(1));
        Ok(ConnPermit {
            gate: Arc::clone(self),
            key,
        })
    }

    /// A handshake permit: at once if one is free, else after a bounded wait in the queue.
    ///
    /// # Errors
    /// [`Refusal::HandshakeQueue`] when the queue is full.
    pub(crate) async fn handshake(&self) -> Result<OwnedSemaphorePermit, Refusal> {
        if let Ok(p) = Arc::clone(&self.handshakes).try_acquire_owned() {
            return Ok(p);
        }
        // SEAM-12 INV-NET-18: interim lb-local gate: handshakes in flight are bounded, and so is their queue
        let queued = self.waiting.fetch_add(1, Ordering::AcqRel);
        let _counted = Waiting(&self.waiting);
        if queued >= self.limits.handshake_queue {
            return Err(Refusal::HandshakeQueue);
        }
        Arc::clone(&self.handshakes)
            .acquire_owned()
            .await
            .map_err(|_| Refusal::HandshakeQueue)
    }

    /// The live counts: (connections, sources), for the tests.
    #[cfg(all(test, feature = "bed-file-identity"))]
    pub(crate) fn live(&self) -> (usize, usize) {
        let s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        (s.total, s.sources.len())
    }
}
