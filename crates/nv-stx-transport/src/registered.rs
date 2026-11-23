//! The process's payload pool memory, by pool, for SEAM-18's gauge `nvstx_transport_registered_bytes{service,pool}`
//! (SEAM-09 §3.17 "registered memory"; S5.10 task 3, the buffer-retirement observable).
//!
//! Each pool holds one [`Registration`] for the bytes it allocated or mapped once (SEAM-09 INV-TR-27: once per pool,
//! never per object). The count rises when the pool is built and falls only when the pool's last holder (its handle,
//! a lease, a ledger over its slots) drops it, so a gauge that returns to its idle value after a peer's restart or
//! crash shows every pool of that peer's sessions retired. Bytes a pool can never free (a quarantined slot, SEAM-09
//! INV-TR-35) stay counted for the life of the process ([`Registration::hold`]).
//!
//! What the `pool` values are on main (SEAM-18 `registered_pool` is still `todo_domain`): `host`, the kernel broker's
//! heap pools (`HostPool`), and `relay`, the local-IPC GET relay memfd pools (`local_ipc::relay::RelayPool`), counted
//! in each process that maps one (the lb that creates it and the storage that adopts it: the two services' series
//! cover the same pages and are never summed). No pool on main is registered with a device yet (`HostLease::expose`
//! has no service caller), so the gauge counts the memory the payload path holds for registration, not an MR.
//!
//! A `Relaxed` atomic per pool kind, changed only at pool construction and drop, never per I/O (SEAM-18 INV-TEL-31).

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// A pool kind: the gauge's `pool` label value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RegisteredPool {
    /// A kernel broker heap pool (`HostPool` over its own slots).
    Host,
    /// A local-IPC GET relay pool (`RelayPool`, created or adopted).
    Relay,
}

impl RegisteredPool {
    /// Every kind, in label order.
    pub const ALL: [RegisteredPool; 2] = [RegisteredPool::Host, RegisteredPool::Relay];

    /// The `pool` label value.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Relay => "relay",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Host => 0,
            Self::Relay => 1,
        }
    }
}

/// The bytes held per pool kind.
#[derive(Debug)]
pub struct Gauge {
    bytes: [AtomicU64; 2],
}

impl Gauge {
    /// An empty gauge.
    pub const fn new() -> Gauge {
        Gauge {
            bytes: [AtomicU64::new(0), AtomicU64::new(0)],
        }
    }

    /// The bytes `pool`'s kind holds now.
    pub fn bytes(&self, pool: RegisteredPool) -> u64 {
        self.bytes.get(pool.index()).map_or(0, |b| b.load(Relaxed))
    }

    /// Every kind's bytes, in [`RegisteredPool::ALL`] order.
    pub fn snapshot(&self) -> [(RegisteredPool, u64); 2] {
        RegisteredPool::ALL.map(|p| (p, self.bytes(p)))
    }

    fn add(&self, pool: RegisteredPool, n: u64) {
        if let Some(b) = self.bytes.get(pool.index()) {
            b.fetch_add(n, Relaxed);
        }
    }

    fn sub(&self, pool: RegisteredPool, n: u64) {
        if let Some(b) = self.bytes.get(pool.index()) {
            b.fetch_sub(n, Relaxed);
        }
    }
}

impl Default for Gauge {
    fn default() -> Self {
        Self::new()
    }
}

/// This process's gauge: what the services log.
pub static PROCESS: Gauge = Gauge::new();

/// One pool's bytes in a [`Gauge`]: added when made, subtracted when dropped.
#[derive(Debug)]
pub struct Registration {
    gauge: &'static Gauge,
    pool: RegisteredPool,
    bytes: u64,
}

impl Registration {
    /// Counts `bytes` of kind `pool` in `gauge` until the registration drops.
    pub fn new(gauge: &'static Gauge, pool: RegisteredPool, bytes: u64) -> Registration {
        gauge.add(pool, bytes);
        Registration { gauge, pool, bytes }
    }

    /// Keeps up to `bytes` of this registration counted for the life of the process (memory the pool can never free,
    /// SEAM-09 INV-TR-35); the drop subtracts only the rest.
    pub fn hold(&mut self, bytes: u64) {
        self.bytes = self.bytes.saturating_sub(bytes);
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.gauge.sub(self.pool, self.bytes);
    }
}

/// The last values a reporter logged: [`Changes::next`] answers only when one changed (and the first time, the idle
/// value), so a service logs the gauge on change, not per tick.
#[derive(Debug, Default)]
pub struct Changes {
    last: Option<[(RegisteredPool, u64); 2]>,
}

impl Changes {
    /// `gauge`'s values if they differ from the last answered ones.
    pub fn next(&mut self, gauge: &Gauge) -> Option<[(RegisteredPool, u64); 2]> {
        let now = gauge.snapshot();
        if self.last == Some(now) {
            return None;
        }
        self.last = Some(now);
        Some(now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A registration counts until it drops; a held part stays; a reporter answers the idle value once, then only on a
    /// change.
    #[test]
    fn a_registration_counts_until_dropped_and_the_reporter_answers_on_change() {
        static G: Gauge = Gauge::new();
        let mut c = Changes::default();
        let idle = [(RegisteredPool::Host, 0), (RegisteredPool::Relay, 0)];
        assert_eq!(c.next(&G), Some(idle));
        assert_eq!(c.next(&G), None, "no change, no line");
        let r = Registration::new(&G, RegisteredPool::Relay, 4096);
        let mut h = Registration::new(&G, RegisteredPool::Host, 1000);
        assert_eq!(
            c.next(&G),
            Some([(RegisteredPool::Host, 1000), (RegisteredPool::Relay, 4096)])
        );
        drop(r);
        assert_eq!(G.bytes(RegisteredPool::Relay), 0);
        h.hold(10);
        drop(h);
        assert_eq!(G.bytes(RegisteredPool::Host), 10, "held bytes stay counted");
        assert_eq!(
            c.next(&G),
            Some([(RegisteredPool::Host, 10), (RegisteredPool::Relay, 0)])
        );
    }
}
