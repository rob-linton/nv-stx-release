//! SEAM-03 §3.14 MVCC GC coordination (WP-D3-02 task 3; XO GO of 8 November 2026): the broker instance lease and the
//! one fenced GC coordinator of the deployment. Without it nothing ever advances TiKV's GC safe point, and retained MVCC
//! history grows without bound on every node ([ARCH] MVP §6 L401; CHECK H1 L54).
//!
//! - **Active set (holder side).** Every transaction and snapshot this broker starts is registered in [`ActiveSet`]
//!   *before* its timestamp is requested (§3.14 table, "an instance adds a transaction to its active set before
//!   requesting its start timestamp") and leaves it when its guard drops. A registered entry whose timestamp is not yet
//!   known counts at its floor: the newest timestamp this broker had received when the entry registered. PD's TSO is
//!   strictly increasing across requests, so a timestamp requested after another one was received is larger: the floor
//!   never exceeds the entry's timestamp.
//! - **Broker instance lease.** [`BrokerLease::renew`] (every [`GcConfig::broker_renew_every`]) writes this instance's
//!   ProtectedTimestampLease `0x05` with `protected_ts` = min(renewal TSO, every active entry's timestamp or floor). The
//!   first renewal is the registration: it reads SafePoint and refuses `protected_ts <= safe_point` with
//!   `MD_SNAPSHOT_TOO_OLD`, and writes RegistrationEpoch, so it serialises with every advancement. The broker admits a
//!   new transaction only while its lease is current: registered, not fenced, and less than TTL − 10 s (monotonic) since
//!   the last successful renewal was sent. Otherwise `MD_AUTHORITY_UNAVAILABLE` (retried). A renewal that finds the
//!   lease fenced answers `MD_LEASE_FENCED`: that lease is never continued, the broker moves to a fresh `MvccLeaseId` at
//!   the next `InstanceGeneration`, and the renewal registers it at once through the same SafePoint check
//!   ([`crate::authority::TikvAuthority::renew_gc_lease`]; no restart needed). New transactions meanwhile get
//!   `MD_AUTHORITY_UNAVAILABLE`, never `MD_LEASE_FENCED`: they are not work under the fenced lease.
//! - **Coordinator.** [`GcCoordinator::tick`] campaigns for or renews GcCoordinatorLease `0x04` (TTL 30 s), and every
//!   [`GcConfig::cycle`] runs one advancement transaction that rewrites its own coordinator lease (a lost epoch
//!   conflicts and never writes), scans every lease, and writes `SafePoint = max(old, min(min protected_ts of Active or
//!   Expired leases - 1, ts(now - min_mvcc_history)))` with RegistrationEpoch. Only after that commit does it call the
//!   pinned client's `gc` (cleanup of locks below the safe point, then PD's GC safe point). An Active lease past
//!   `expires_at + grace` is written Fenced in a later transaction of its own and excluded only from the next
//!   advancement on (§3.14 step 4). Any uncertainty (no coordinator lease, an unreadable record, a failed TSO or commit)
//!   pauses advancement.
//! - **Sweep** (§3.14 state diagram "Fenced --> [*]"). Every cycle, after the advancement, and also when the advancement
//!   paused on [`MAX_LEASES`], the coordinator deletes up to [`SWEEP_BATCH`] Fenced lease rows whose expiry is more than
//!   `grace + min_mvcc_history` old, in one transaction that guards its epoch. Every broker restart or fence leaves one
//!   Fenced row; without the sweep they reach [`MAX_LEASES`] and advancement pauses for good. A Fenced row is already
//!   excluded from every advancement, so deleting it never lowers protection; the retention lets a returning holder read
//!   its own Fenced state, and after it a holder whose registered row is gone still fails `MD_LEASE_FENCED`
//!   ([`BrokerLease::renew`]). Active, Expired, Released and unreadable rows are never deleted here.
//! - **ts(t)** (OD-MD-16): a TiKV timestamp is PD's physical milliseconds `<< 18` plus a logical counter, so
//!   `ts(now - h)` is `((now_tso >> 18) - h_ms) << 18`, taken from a fresh TSO, never from a host clock.
//!
//! Out of this slice: snapshot leases for CP-002/CP-005 readers (no such reader exists yet), LeaseOwnerIndex `0x06`,
//! BrokerInstance `0x07`, a backup/replay retention floor (none exists), and the `Released` state.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nv_stx_errors::backoff::{BackoffPolicy, Jitter};
use nv_stx_errors::{Deadline, NvStxError, err, md};
use nv_stx_metadata::authority::{MAX_SNAPSHOT_HOLD, MdError};
use nv_stx_metadata::records::deployment_gc::{
    self as dg, GcCallOutcome, GcCoordinatorLease, InstanceRef, LeaseKind, LeaseState,
    OwnerScopeKind, ProtectedTimestampLease, RegistrationEpoch, SafePoint,
};
use tikv_client::{
    CheckLevel, Key, Timestamp, TimestampExt, Transaction, TransactionClient, TransactionOptions,
};

use crate::authority::map_client_error;

/// The logical bits of a TiKV timestamp (OD-MD-16).
const LOGICAL_BITS: u32 = 18;
/// At most this many leases per deployment (§3.14 defaults); more fails the advancement closed.
pub const MAX_LEASES: u32 = 65_536;
/// Fenced lease rows one sweep deletes at most: with the coordinator-lease rewrite that guards the epoch, one
/// transaction stays within 256 mutations (SEAM-03 INV-MD-08).
pub const SWEEP_BATCH: usize = 255;
/// The pause reason when the lease range holds more than [`MAX_LEASES`] rows; the sweep still runs after it.
const TOO_MANY_LEASES: &str = "more leases than the deployment bound";

/// The keys of the Fenced lease rows a sweep at `t_ms` deletes, in scan order, at most [`SWEEP_BATCH`]: state Fenced
/// and `t_ms > expires_at_tso_ms + keep_ms`. A row that does not decode is kept (advancement already pauses on it).
fn sweepable(rows: &[(Vec<u8>, Vec<u8>)], t_ms: u64, keep_ms: u64) -> Vec<Vec<u8>> {
    rows.iter()
        .filter(|(k, v)| {
            dg::decode_lease(k, v).is_ok_and(|(l, _)| {
                matches!(l.lease_state(), Ok(LeaseState::Fenced))
                    && t_ms > l.expires_at_tso_ms.saturating_add(keep_ms)
            })
        })
        .take(SWEEP_BATCH)
        .map(|(k, _)| k.clone())
        .collect()
}

/// PD physical milliseconds of a TiKV timestamp.
#[must_use]
pub fn physical_ms(ts: u64) -> u64 {
    ts >> LOGICAL_BITS
}

/// The TiKV timestamp at PD physical milliseconds `ms` (logical 0): `ts(t)` of §3.14 (OD-MD-16).
#[must_use]
pub fn ts_at_ms(ms: u64) -> u64 {
    ms << LOGICAL_BITS
}

/// The §3.14 timings. [`GcConfig::default`] is the seam's defaults; only tests shorten them.
#[derive(Clone, Copy, Debug)]
pub struct GcConfig {
    pub broker_ttl: Duration,
    pub broker_renew_every: Duration,
    pub coordinator_ttl: Duration,
    pub coordinator_renew_every: Duration,
    pub cycle: Duration,
    pub min_mvcc_history: Duration,
    /// How long past `expires_at` the coordinator waits before fencing a lease.
    pub grace: Duration,
    /// Set only by [`GcConfig::for_test`]: lets a test run with `min_mvcc_history` at or below
    /// [`MAX_SNAPSHOT_HOLD`]. Private, so outside this crate a config comes only from `default()` or `for_test`.
    short_history_for_test: bool,
}

impl Default for GcConfig {
    fn default() -> Self {
        Self {
            broker_ttl: Duration::from_secs(30),
            broker_renew_every: Duration::from_secs(5),
            coordinator_ttl: Duration::from_secs(30),
            coordinator_renew_every: Duration::from_secs(10),
            cycle: Duration::from_secs(60),
            min_mvcc_history: Duration::from_secs(600),
            grace: Duration::from_secs(10),
            short_history_for_test: false,
        }
    }
}

impl GcConfig {
    /// Test timings (real-TiKV scenarios and unit tests only): every bound scaled by the caller.
    #[cfg(any(test, feature = "test-doubles"))]
    #[must_use]
    pub fn for_test(min_mvcc_history: Duration, ttl: Duration) -> Self {
        Self {
            broker_ttl: ttl,
            broker_renew_every: ttl / 6,
            coordinator_ttl: ttl,
            coordinator_renew_every: ttl / 3,
            cycle: Duration::ZERO,
            min_mvcc_history,
            grace: ttl / 3,
            short_history_for_test: true,
        }
    }

    /// OD-MD-35: `min_mvcc_history` must exceed [`MAX_SNAPSHOT_HOLD`], so a snapshot held to its bound is never below
    /// the safe point before its hold ends. A shorter history (a mutated public field) is refused: the broker never
    /// registers and the coordinator never advances.
    ///
    /// # Errors
    /// The reason, when the history is at or below the hold bound outside [`GcConfig::for_test`].
    pub fn check(&self) -> Result<(), &'static str> {
        if !self.short_history_for_test && self.min_mvcc_history <= MAX_SNAPSHOT_HOLD {
            return Err("min_mvcc_history is not above MAX_SNAPSHOT_HOLD (OD-MD-35)");
        }
        Ok(())
    }

    /// A holder stops using a lease this long after its last successful renewal was sent: TTL − 10 s at the
    /// defaults (§3.14 step 2), a third of the TTL below it.
    fn holder_stop(ttl: Duration) -> Duration {
        ttl.saturating_sub(Duration::from_secs(10)).max(ttl / 3 * 2)
    }

    fn ms(d: Duration) -> u64 {
        u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
    }
}

fn unavailable() -> MdError {
    NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build()
}

fn fenced() -> MdError {
    NvStxError::builder(md::MD_LEASE_FENCED).build()
}

fn too_old() -> MdError {
    NvStxError::builder(md::MD_SNAPSHOT_TOO_OLD).build()
}

fn client_err(e: &tikv_client::Error) -> MdError {
    map_client_error(e, None)
}

/// SEAM-20 §3.12 `md.txn_conflict` (SEAM-03 §3.8): 5 ms doubling to 50 ms, full jitter, 4 attempts (3 retries).
pub(crate) const MD_TXN_CONFLICT: BackoffPolicy = BackoffPolicy {
    initial: Duration::from_millis(5),
    multiplier: 2,
    cap: Duration::from_millis(50),
    max_attempts: 4,
    jitter: Jitter::Full,
};

/// One uniform draw for a backoff delay ([`BackoffPolicy::delay`]).
fn random_draw() -> Result<u64, MdError> {
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    let mut b = [0u8; 8];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| NvStxError::builder(err::ERR_INTERNAL).build())?;
    Ok(u64::from_le_bytes(b))
}

/// The broker's `md.txn_conflict` loop ([`MD_TXN_CONFLICT`]) around one registration attempt: `attempt` runs with a
/// fresh lease ID each time, so a retry is a new transaction for a new row. Only `MD_CONFLICT` is retried, and a
/// retry starts only if its backoff ends before `deadline`; the last conflict, or any other error, reaches the caller.
pub(crate) async fn retry_registration<T, F, Fut>(
    deadline: Deadline,
    mut attempt: F,
) -> Result<T, MdError>
where
    F: FnMut([u8; 16]) -> Fut,
    Fut: core::future::Future<Output = Result<T, MdError>>,
{
    let mut attempts = 1;
    loop {
        match attempt(random_id()?).await {
            // SEAM-20 INV-ERR-21: the broker is the one layer that retries an idempotent closure's conflict
            Err(e) if e.code() == md::MD_CONFLICT => {
                let wait = MD_TXN_CONFLICT.delay(attempts, random_draw()?);
                if attempts >= MD_TXN_CONFLICT.max_attempts
                    || deadline
                        .remaining(Instant::now())
                        .is_none_or(|left| left <= wait)
                {
                    tracing::warn!(
                        code = %e.code(),
                        attempt = attempts,
                        "cp-019: a namespace lease registration conflicted on its last attempt"
                    );
                    return Err(e);
                }
                tokio::time::sleep(wait).await;
                attempts += 1;
            }
            r => return r,
        }
    }
}

fn random_id() -> Result<[u8; 16], MdError> {
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    let mut b = [0u8; 16];
    loop {
        SystemRandom::new()
            .fill(&mut b)
            .map_err(|_| NvStxError::builder(err::ERR_INTERNAL).build())?;
        if b.iter().any(|x| *x != 0) {
            return Ok(b);
        }
    }
}

/// (S4.2 C1) A namespace snapshot lease this broker registered: its id and the timestamp it protects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NamespaceLease {
    pub lease_id: [u8; 16],
    pub protected_ts: u64,
}

/// (S4.2 C1) The Active ProtectedTimestampLease row a namespace registration at start timestamp `t` writes, owned by
/// `Namespace{tenant, namespace}` and held by `holder`, protecting `t` for `ttl_ms` (its hard bound, `max_until`, is
/// the same: nothing renews it).
///
/// # Errors
/// `MD_SNAPSHOT_TOO_OLD` for `t` at or below the SafePoint `safe_point` (SEAM-03 INV-MD-21); `MD_VALUE_MALFORMED` for
/// a row its own codec refuses (a zero ttl, a broker kind).
#[allow(clippy::too_many_arguments)]
pub fn namespace_lease(
    lease_id: [u8; 16],
    tenant: &[u8; 16],
    namespace: &[u8; 16],
    kind: LeaseKind,
    t: u64,
    safe_point: u64,
    ttl_ms: u64,
    holder: InstanceRef,
) -> Result<ProtectedTimestampLease, MdError> {
    // SEAM-03 INV-MD-21: registration reads SafePoint and refuses a timestamp it already passed
    if t <= safe_point {
        return Err(too_old());
    }
    let expires = physical_ms(t).saturating_add(ttl_ms);
    let row = ProtectedTimestampLease {
        lease_id: lease_id.to_vec(),
        owner_scope: OwnerScopeKind::Namespace as i32,
        owner_tenant: tenant.to_vec(),
        owner_namespace: namespace.to_vec(),
        kind: kind as i32,
        protected_ts: t,
        registered_ts: t,
        expires_at_tso_ms: expires,
        max_until_tso_ms: expires,
        holder_instance: Some(holder),
        holder_epoch: 1,
        state: LeaseState::Active as i32,
        ..ProtectedTimestampLease::default()
    };
    if ttl_ms == 0 || kind == LeaseKind::BrokerInstance {
        return Err(NvStxError::builder(md::MD_VALUE_MALFORMED).build());
    }
    // the row's own codec rules (encode_record checks the body), before it is written
    dg::encode_record(&dg::lease_key(&lease_id)?, &row, 1)?;
    Ok(row)
}

/// (S4.2 C1) Whether `l` is a namespace lease of `(tenant, namespace)` held by `holder`, which may release it.
#[must_use]
pub fn releasable(
    l: &ProtectedTimestampLease,
    tenant: &[u8; 16],
    namespace: &[u8; 16],
    holder: &InstanceRef,
) -> bool {
    l.owner_scope == OwnerScopeKind::Namespace as i32
        && l.owner_tenant.as_slice() == tenant.as_slice()
        && l.owner_namespace.as_slice() == namespace.as_slice()
        && l.holder_instance.as_ref() == Some(holder)
}

/// Why one read of the ProtectedTimestampLease range gave no lease set.
#[derive(Debug)]
pub(crate) enum LeaseRowsError {
    /// More rows than [`MAX_LEASES`].
    TooMany,
    /// A row that fails the strict decode ([`dg::decode_lease`]), with the codec's refusal.
    Malformed(MdError),
}

/// SEAM-03 §3.14: the bounds and row limit of one read of every ProtectedTimestampLease `0x05` row,
/// `[01 40 05, 01 40 06)` asking for [`MAX_LEASES`] + 1 rows (one more than the bound, so an overfull range shows). The
/// coordinator's advancement and (S4.3 C2) the retirement census's pin check read exactly this.
///
/// # Errors
/// The key codec's refusal (never, for these fixed keys).
pub(crate) fn lease_scan_bounds() -> Result<(Vec<u8>, Vec<u8>, u32), MdError> {
    let (lo, hi) = dg::lease_range()?;
    Ok((lo, hi, MAX_LEASES + 1))
}

/// SEAM-03 §3.14: the rows of one [`lease_scan_bounds`] read, each strictly decoded by [`dg::decode_lease`] (§3.5
/// header, body rules, the key's `lease_id`), in scan order.
///
/// # Errors
/// [`LeaseRowsError::TooMany`] for more than [`MAX_LEASES`] rows (before any decode); [`LeaseRowsError::Malformed`]
/// for the first row that does not decode: the whole set fails, never a set without it.
pub(crate) fn decode_lease_rows(
    rows: impl IntoIterator<Item = (Vec<u8>, Vec<u8>)>,
) -> Result<Vec<ProtectedTimestampLease>, LeaseRowsError> {
    let rows: Vec<_> = rows.into_iter().collect();
    if rows.len() > MAX_LEASES as usize {
        return Err(LeaseRowsError::TooMany);
    }
    rows.iter()
        // SEAM-03 INV-MD-20: an unreadable lease could be protecting anything; it is never skipped
        .map(|(k, v)| {
            dg::decode_lease(k, v)
                .map(|(l, _)| l)
                .map_err(|e| LeaseRowsError::Malformed(e.into()))
        })
        .collect()
}

/// (S4.3 C2; SEAM-03 owner nv-stx5's ruling R-S43C1-d) Whether lease `l` blocks a retirement census of namespace
/// `(tenant, namespace)` taken at `census_ts`. It blocks when its kind, state or owner scope is not a listed one
/// (whatever its timestamp), and otherwise when it is not Released, its `protected_ts` is below `census_ts`, and its
/// owner covers the namespace:
/// - `Namespace` with `owner_namespace` = `namespace` (the tenant is not compared: a stamp naming the namespace under
///   another tenant still blocks);
/// - `Administrative` (the tenant scope) with `owner_tenant` = `tenant`, or with no `owner_tenant` (the whole
///   administrative domain);
/// - `Deployment`, which covers every namespace;
/// - `Infrastructure`: the ruling names no rule for it, so it is taken as covering (fail closed; no writer of such a
///   lease exists today).
///
/// Active, Expired and Fenced leases all block: only Released ends a lease for the census.
///
/// One exception (R-S43C1-e): a live broker's own self-renewed lease (`BrokerInstance`, Active, not past its
/// `expires_at_tso_ms` at the census) protects only that broker's read snapshots, and SEAM-03 INV-MD-62 kills each of
/// those [`MAX_SNAPSHOT_HOLD`] after it opens (`nv_stx_metadata::authority::snapshot_scope` clamps the scope deadline
/// to open + hold; every snapshot read refuses past it, `MD_DEADLINE`). So it blocks only when its `protected_ts` is
/// below `census_ts - MAX_SNAPSHOT_HOLD` (TSO milliseconds). A snapshot inside that window can still read after the
/// census; the KMS waits it out (`nv_stx_kms_proto::retire::RETIRE_SNAPSHOT_HOLD_MS`, asserted equal to
/// [`MAX_SNAPSHOT_HOLD`] by storage). A fenced or expired broker lease keeps blocking until the sweep deletes it.
#[must_use]
pub(crate) fn lease_blocks_census(
    l: &ProtectedTimestampLease,
    tenant: &[u8; 16],
    namespace: &[u8; 16],
    census_ts: u64,
) -> bool {
    if l.kind == LeaseKind::BrokerInstance as i32
        && l.state == LeaseState::Active as i32
        && l.expires_at_tso_ms >= physical_ms(census_ts)
    {
        let hold_ms = u64::try_from(MAX_SNAPSHOT_HOLD.as_millis()).unwrap_or(u64::MAX);
        let floor = ts_at_ms(physical_ms(census_ts).saturating_sub(hold_ms));
        return l.protected_ts < floor;
    }
    // SEAM-03 INV-MD-20: what the census cannot classify could be protecting the namespace
    if !matches!(LeaseKind::try_from(l.kind), Ok(k) if k != LeaseKind::Unspecified) {
        return true;
    }
    let state = match LeaseState::try_from(l.state) {
        Ok(LeaseState::Unspecified) | Err(_) => return true,
        Ok(s) => s,
    };
    let covers = match OwnerScopeKind::try_from(l.owner_scope) {
        Ok(OwnerScopeKind::Unspecified) | Err(_) => return true,
        Ok(OwnerScopeKind::Namespace) => l.owner_namespace.as_slice() == namespace.as_slice(),
        Ok(OwnerScopeKind::Administrative) => {
            l.owner_tenant.is_empty() || l.owner_tenant.as_slice() == tenant.as_slice()
        }
        Ok(OwnerScopeKind::Deployment | OwnerScopeKind::Infrastructure) => true,
    };
    state != LeaseState::Released && covers && l.protected_ts < census_ts
}

/// (S4.3 C2; SEAM-03 owner nv-stx5's ruling R-S43C1-d) The retirement census's pin check of namespace
/// `(tenant, namespace)` in the census's own raw snapshot `snap` at `census_ts`: the SafePoint as of the snapshot
/// (`MD_SNAPSHOT_TOO_OLD` when the census is at or below it), then the GC coordinator's lease read
/// ([`lease_scan_bounds`], [`decode_lease_rows`]) in that same snapshot, each lease through [`lease_blocks_census`].
/// Only the bool leaves CP-019: no lease row, ID or timestamp is returned or logged.
///
/// Backup pins (SEAM-24 source pins) and the reclaim floor (§3.15) have no records today, so they count as none. A
/// future backup-pin or reclaim-floor record family MUST join this predicate (read in the same snapshot, failing
/// closed on a row it cannot decode) before it holds a pin, or a census could pass while that pin still reads below it.
///
/// # Errors
/// `MD_SNAPSHOT_TOO_OLD`; the SafePoint's or a lease's decode refusal (`MD_VALUE_MALFORMED`, …);
/// `ERR_LIMIT_EXCEEDED` for more than [`MAX_LEASES`] lease rows; the store's failure class.
pub(crate) async fn census_pin_blocks<S: crate::lb_adapter::PolicySnapshot>(
    snap: &mut S,
    tenant: &[u8; 16],
    namespace: &[u8; 16],
    census_ts: u64,
) -> Result<bool, MdError> {
    // SEAM-03 INV-MD-21: never a census read at or below the safe point, as the census's own snapshot sees it
    let sp_key = dg::safe_point_key()?;
    if let Some(v) = snap.get(sp_key.clone()).await? {
        let (sp, _) = dg::decode_record::<SafePoint>(&sp_key, &v)?;
        if census_ts <= sp.safe_point_ts {
            tracing::warn!(
                "cp-019: retirement census pin check: the census snapshot is at or below the GC safe point"
            );
            return Err(too_old());
        }
    }
    let (lo, hi, limit) = lease_scan_bounds()?;
    let rows = snap.scan(lo, hi, limit).await?;
    let leases = decode_lease_rows(rows).map_err(|e| match e {
        LeaseRowsError::TooMany => {
            tracing::warn!(
                max = MAX_LEASES,
                "cp-019: retirement census pin check: more leases than the deployment bound"
            );
            NvStxError::builder(err::ERR_LIMIT_EXCEEDED).build()
        }
        LeaseRowsError::Malformed(e) => {
            tracing::warn!(code = %e.code(), "cp-019: retirement census pin check: a lease row does not decode");
            e
        }
    })?;
    let blocking = leases
        .iter()
        .filter(|l| lease_blocks_census(l, tenant, namespace, census_ts))
        .count();
    if blocking > 0 {
        tracing::info!(
            blocking,
            leases = leases.len(),
            "cp-019: retirement census pin check: a pin covering the namespace is older than the census"
        );
    }
    Ok(blocking > 0)
}

fn optimistic() -> TransactionOptions {
    // a dropped GC transaction is logged, never a panic in the storage process
    TransactionOptions::new_optimistic().drop_check(CheckLevel::Warn)
}

/// `advanced_at_ns` from the advancing transaction's own PD timestamp (SEAM-06: no host clock; display only).
fn pd_ns(ts: u64) -> i64 {
    i64::try_from(physical_ms(ts).saturating_mul(1_000_000)).unwrap_or(i64::MAX)
}

// ------------------------------------------------------------------------------------------------------------------
// Active set

#[derive(Clone, Copy)]
struct Entry {
    floor: u64,
    ts: Option<u64>,
    /// A guarded (writing) transaction, which can publish; a read-only snapshot never can.
    writer: bool,
}

/// How often [`BrokerLease::drain_writers_before`] looks at the active set again.
const DRAIN_POLL: Duration = Duration::from_millis(2);

#[derive(Default)]
struct ActiveInner {
    next: u64,
    entries: BTreeMap<u64, Entry>,
    /// The newest timestamp this broker has received.
    last_seen: u64,
    /// SEAM-05 OD-IO-05: writers whose commit was undetermined, by `CommitId`, at the timestamp they read at; each may
    /// still commit until a reconcile settles it ([`BrokerLease::settled`]). Not GC protection (that ended with the
    /// transaction): only what a policy writer's drain waits for.
    undetermined: BTreeMap<[u8; 16], u64>,
}

/// The transactions and snapshots this broker has open (§3.14 broker instance lease).
#[derive(Default)]
pub struct ActiveSet(Mutex<ActiveInner>);

impl ActiveSet {
    fn lock(&self) -> std::sync::MutexGuard<'_, ActiveInner> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[cfg(test)]
    fn note_seen(&self, ts: u64) {
        let mut g = self.lock();
        g.last_seen = g.last_seen.max(ts);
    }

    /// The lowest timestamp any open entry reads at, or may read at once its timestamp arrives, capped at `now_ts`.
    fn protected(&self, now_ts: u64) -> u64 {
        let mut g = self.lock();
        g.last_seen = g.last_seen.max(now_ts);
        g.entries
            .values()
            .map(|e| e.ts.unwrap_or(e.floor))
            .fold(now_ts, u64::min)
    }

    /// The open writing transactions that may read below `ts`: started at a timestamp below it, or not yet started
    /// with a floor below it (its timestamp, once it arrives, may still be below `ts`).
    fn writers_before(&self, ts: u64) -> Vec<u64> {
        self.lock()
            .entries
            .iter()
            .filter(|(_, e)| e.writer && e.ts.unwrap_or(e.floor) < ts)
            .map(|(id, _)| *id)
            .collect()
    }

    /// The undetermined commits that read below `ts`.
    fn undetermined_before(&self, ts: u64) -> Vec<[u8; 16]> {
        self.lock()
            .undetermined
            .iter()
            .filter(|(_, at)| **at < ts)
            .map(|(id, _)| *id)
            .collect()
    }

    /// How many of `ids` are still open and of `commits` still unsettled.
    fn still_open(&self, ids: &[u64], commits: &[[u8; 16]]) -> usize {
        let g = self.lock();
        ids.iter().filter(|id| g.entries.contains_key(id)).count()
            + commits
                .iter()
                .filter(|c| g.undetermined.contains_key(*c))
                .count()
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.lock().entries.len()
    }
}

/// One open transaction or snapshot of this broker; it leaves the active set when dropped.
pub struct ActiveGuard {
    lease: Arc<BrokerLease>,
    id: u64,
}

impl ActiveGuard {
    /// Records the timestamp the entry reads at, once the TSO answered.
    pub(crate) fn started(&self, ts: u64) {
        let mut g = self.lease.active.lock();
        g.last_seen = g.last_seen.max(ts);
        if let Some(e) = g.entries.get_mut(&self.id) {
            e.ts = Some(ts);
        }
    }

    /// Marks the entry a guarded (writing) transaction, one a policy writer's drain waits for (SEAM-05 G2).
    pub(crate) fn writes(&self) {
        if let Some(e) = self.lease.active.lock().entries.get_mut(&self.id) {
            e.writer = true;
        }
    }

    /// The writer's commit `commit` was undetermined: it may still commit after this guard drops, so a policy
    /// writer's drain keeps waiting for it until [`BrokerLease::settled`] (SEAM-05 G2, INV-MD-60).
    pub(crate) fn undetermined(&self, commit: [u8; 16]) {
        let mut g = self.lease.active.lock();
        let at = g.entries.get(&self.id).map(|e| e.ts.unwrap_or(e.floor));
        // an entry already gone cannot happen (the guard holds it); fail closed with the oldest timestamp
        g.undetermined.insert(commit, at.unwrap_or(0));
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.lease.active.lock().entries.remove(&self.id);
    }
}

// ------------------------------------------------------------------------------------------------------------------
// Broker instance lease

struct HolderState {
    /// The current lease's `MvccLeaseId` (a fresh one after a fence).
    lease_id: [u8; 16],
    /// The current holder instance (its generation rises with every re-registration after a fence).
    instance: InstanceRef,
    registered: bool,
    /// The last renewal found the lease fenced and the broker has not re-registered yet.
    fenced: bool,
    /// Monotonic time until which the lease may be used (last successful renewal's send time + TTL − 10 s).
    valid_until: Option<Instant>,
    /// The SafePoint read by the last successful renewal (never above the recorded one: it only grows).
    safe_point: u64,
}

/// This broker instance's ProtectedTimestampLease and the active set it protects (§3.14).
pub struct BrokerLease {
    active: ActiveSet,
    state: Mutex<HolderState>,
    cfg: GcConfig,
}

/// What one renewal did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Renewed {
    Registered { protected_ts: u64 },
    Renewed { protected_ts: u64 },
}

impl BrokerLease {
    /// A lease for a new broker instance (a fresh random `InstanceId` at generation 1, and a fresh `MvccLeaseId`); it
    /// admits nothing until its first [`BrokerLease::renew`] registers it.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the system RNG fails.
    pub fn new(cfg: GcConfig) -> Result<Arc<Self>, MdError> {
        if let Err(why) = cfg.check() {
            // SEAM-03 INV-MD-21 OD-MD-35: a history inside the snapshot hold bound could collect a held snapshot
            tracing::error!(why, "cp-019: MVCC broker lease refused its configuration");
            return Err(NvStxError::builder(err::ERR_INTERNAL).build());
        }
        Ok(Arc::new(Self {
            active: ActiveSet::default(),
            state: Mutex::new(HolderState {
                lease_id: random_id()?,
                instance: InstanceRef {
                    instance_id: random_id()?.to_vec(),
                    generation: 1,
                },
                registered: false,
                fenced: false,
                valid_until: None,
                safe_point: 0,
            }),
            cfg,
        }))
    }

    /// SEAM-03 INV-MD-24: the current lease was found fenced (or its row gone). Work under it fails
    /// (`MD_LEASE_FENCED`, returned to the renewal; a new transaction gets `MD_AUTHORITY_UNAVAILABLE` until the broker
    /// re-registers, [`BrokerLease::admit`]); the
    /// broker moves to a fresh `MvccLeaseId` and the next `InstanceGeneration`, and its next renewal registers that
    /// through the normal registration, which reads SafePoint and refuses (`MD_SNAPSHOT_TOO_OLD`) while any of its open
    /// work still reads below it. It never continues the old lease and never restarts itself.
    fn fence_and_rotate(&self, why: &'static str) -> MdError {
        let fresh = random_id();
        let mut s = self.st();
        s.registered = false;
        s.fenced = true;
        s.valid_until = None;
        if let Ok(id) = fresh {
            s.lease_id = id;
            s.instance.generation = s.instance.generation.saturating_add(1);
        }
        tracing::error!(
            why,
            generation = s.instance.generation,
            "cp-019: this broker's MVCC lease is fenced; new transactions wait for its re-registration"
        );
        fenced()
    }

    fn st(&self) -> std::sync::MutexGuard<'_, HolderState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// This instance (the coordinator campaigns as the same instance).
    #[must_use]
    pub fn instance(&self) -> InstanceRef {
        self.st().instance.clone()
    }

    /// The current lease's `MvccLeaseId`.
    #[must_use]
    pub fn lease_id(&self) -> [u8; 16] {
        self.st().lease_id
    }

    /// Whether a new transaction may start now (SEAM-03 INV-MD-21: no timestamp is taken outside a current lease).
    ///
    /// # Errors
    /// `MD_AUTHORITY_UNAVAILABLE` while the lease is not registered (also after a renewal found it fenced, until the
    /// fresh lease registers) or its last renewal is too old.
    pub fn admit(&self) -> Result<(), MdError> {
        let s = self.st();
        // SEAM-03 INV-MD-24: the fenced lease is never continued (its ID is already rotated away), and the renewal
        // that found it learns MD_LEASE_FENCED. A NEW transaction is not work under that lease: it waits for the
        // fresh lease's registration like any unregistered broker, so it is refused retryably (503), never as a
        // fenced holder (409 OperationAborted to an S3 client; XO defect, nv-stx8's M1 c32-major, 9 November 2026)
        if s.fenced && !s.registered {
            return Err(unavailable());
        }
        match s.valid_until {
            Some(t) if s.registered && Instant::now() < t => Ok(()),
            _ => Err(unavailable()),
        }
    }

    /// Admits and registers one transaction or snapshot before its timestamp is requested.
    ///
    /// # Errors
    /// As [`BrokerLease::admit`].
    pub fn enter(self: &Arc<Self>) -> Result<ActiveGuard, MdError> {
        self.admit()?;
        let mut g = self.active.lock();
        let id = g.next;
        g.next += 1;
        let floor = g.last_seen;
        g.entries.insert(
            id,
            Entry {
                floor,
                ts: None,
                writer: false,
            },
        );
        drop(g);
        Ok(ActiveGuard {
            lease: self.clone(),
            id,
        })
    }

    /// SEAM-03 OD-MD-35: a read at `ts` at or below the SafePoint this broker last read is refused.
    ///
    /// # Errors
    /// `MD_SNAPSHOT_TOO_OLD`.
    pub fn check_read_ts(&self, ts: u64) -> Result<(), MdError> {
        if ts <= self.st().safe_point {
            return Err(too_old());
        }
        Ok(())
    }

    /// SEAM-05 G2, OD-IO-05 option 2 (the writer-side drain, XO ruling of 9 November 2026): returns once every
    /// guarded transaction of this broker that may have read below `commit_ts` has ended (committed, refused or rolled
    /// back) and every such transaction whose commit was undetermined is settled by its reconcile. A policy writer
    /// calls it after its commit at `commit_ts` and answers only then: a publication that read the old generation at an
    /// earlier start timestamp is durable or excluded before the change is acknowledged, and every transaction this
    /// broker starts later reads the new one. Read-only snapshots are not waited for (they never publish). This process
    /// only: another broker's transactions are not drained.
    ///
    /// # Errors
    /// `MD_DEADLINE` with effect `committed` when one is still open or unsettled at `deadline`: the change is
    /// committed and in effect for new work, but not acknowledged as drained; a retry bumps and drains again.
    pub async fn drain_writers_before(
        &self,
        commit_ts: u64,
        deadline: Instant,
    ) -> Result<(), MdError> {
        // a commit with no timestamp read back cannot be placed: wait for every writer (fail closed)
        let below = if commit_ts == 0 { u64::MAX } else { commit_ts };
        let ids = self.active.writers_before(below);
        let commits = self.active.undetermined_before(below);
        loop {
            let open = self.active.still_open(&ids, &commits);
            if open == 0 {
                return Ok(());
            }
            let now = Instant::now();
            if now >= deadline {
                // SEAM-05 OD-IO-05: never acknowledge a policy change while an old-generation publication may commit;
                // the change itself did commit, so the error says so (SEAM-20 effect `committed`, never `none`)
                tracing::warn!(
                    open,
                    writers = ids.len(),
                    undetermined = commits.len(),
                    "cp-019: a policy change committed, but publications started before it are still open at its deadline"
                );
                return Err(NvStxError::builder(md::MD_DEADLINE)
                    .effect(nv_stx_errors::Effect::Committed)
                    .build());
            }
            tokio::time::sleep(DRAIN_POLL.min(deadline - now)).await;
        }
    }

    /// SEAM-05 OD-IO-05: the undetermined commit `commit` is settled (its reconcile read or wrote its marker), so it
    /// can no longer commit later; a policy writer's drain stops waiting for it.
    pub fn settled(&self, commit: [u8; 16]) {
        self.active.lock().undetermined.remove(&commit);
    }

    /// The SafePoint this broker last read (0 before the first renewal).
    #[must_use]
    pub fn known_safe_point(&self) -> u64 {
        self.st().safe_point
    }

    /// (S4.2 C1) Registers a snapshot lease owned by namespace `(tenant, namespace)`, held by this broker instance,
    /// at one fresh TiKV timestamp: §3.14 step 1 for a namespace reader. One optimistic transaction reads SafePoint and
    /// refuses a timestamp it already passed (`MD_SNAPSHOT_TOO_OLD`). It writes RegistrationEpoch, so it serialises
    /// with every advancement as the broker lease's registration does, and writes the Active row ([`namespace_lease`]).
    /// Nothing renews it: a holder that dies leaves a row the coordinator fences after its expiry and sweeps.
    ///
    /// Every registration in the deployment writes the one RegistrationEpoch row, so concurrent registrations
    /// conflict at prewrite. A conflict commits nothing, and the next attempt is a fresh transaction with a fresh
    /// lease ID, so the broker retries it itself under `md.txn_conflict` ([`retry_registration`]) within `deadline`;
    /// only the last conflict reaches the caller.
    ///
    /// # Errors
    /// `MD_SNAPSHOT_TOO_OLD`; `MD_CONFLICT` after the bounded retries; the client's class.
    pub async fn register_namespace(
        &self,
        client: &TransactionClient,
        tenant: &[u8; 16],
        namespace: &[u8; 16],
        kind: LeaseKind,
        ttl: Duration,
        deadline: Deadline,
    ) -> Result<NamespaceLease, MdError> {
        retry_registration(deadline, |lease_id| {
            self.register_namespace_once(client, tenant, namespace, kind, ttl, lease_id)
        })
        .await
    }

    /// One attempt of [`Self::register_namespace`], for the lease ID `lease_id`.
    async fn register_namespace_once(
        &self,
        client: &TransactionClient,
        tenant: &[u8; 16],
        namespace: &[u8; 16],
        kind: LeaseKind,
        ttl: Duration,
        lease_id: [u8; 16],
    ) -> Result<NamespaceLease, MdError> {
        let holder = self.instance();
        let mut txn = client
            .begin_with_options(optimistic())
            .await
            .map_err(|e| client_err(&e))?;
        let r = async {
            let t = txn.start_timestamp().version();
            let sp_key = dg::safe_point_key()?;
            let sp = match txn.get(sp_key.clone()).await.map_err(|e| client_err(&e))? {
                Some(v) => dg::decode_record::<SafePoint>(&sp_key, &v)?.0.safe_point_ts,
                None => 0,
            };
            let row = namespace_lease(
                lease_id,
                tenant,
                namespace,
                kind,
                t,
                sp,
                GcConfig::ms(ttl),
                holder,
            )?;
            let re_key = dg::registration_epoch_key()?;
            let (counter, re_rev) =
                match txn.get(re_key.clone()).await.map_err(|e| client_err(&e))? {
                    Some(v) => {
                        let (r, rev) = dg::decode_record::<RegistrationEpoch>(&re_key, &v)?;
                        (r.counter, rev)
                    }
                    None => (0, 0),
                };
            let next = RegistrationEpoch {
                counter: counter.checked_add(1).ok_or_else(unavailable)?,
            };
            txn.put(
                re_key.clone(),
                dg::encode_record(&re_key, &next, re_rev + 1)?,
            )
            .await
            .map_err(|e| client_err(&e))?;
            let key = dg::lease_key(&lease_id)?;
            txn.put(key.clone(), dg::encode_record(&key, &row, 1)?)
                .await
                .map_err(|e| client_err(&e))?;
            Ok::<_, MdError>(t)
        }
        .await;
        match r {
            Ok(t) => {
                txn.commit().await.map_err(|e| client_err(&e))?;
                Ok(NamespaceLease {
                    lease_id,
                    protected_ts: t,
                })
            }
            Err(e) => {
                let _ = txn.rollback().await;
                Err(e)
            }
        }
    }

    /// (S4.2 C1) Ends a namespace lease this instance registered: its row is deleted (a Released row would never be
    /// swept, and enough of them would pause advancement at [`MAX_LEASES`]). A row already gone (fenced and swept) is
    /// done. A row of another holder or owner is refused, and kept.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for another holder's or owner's row; the client's class.
    pub async fn release_namespace(
        &self,
        client: &TransactionClient,
        tenant: &[u8; 16],
        namespace: &[u8; 16],
        lease: &NamespaceLease,
    ) -> Result<(), MdError> {
        let holder = self.instance();
        let key = dg::lease_key(&lease.lease_id)?;
        let mut txn = client
            .begin_with_options(optimistic())
            .await
            .map_err(|e| client_err(&e))?;
        let r = async {
            let Some(v) = txn.get(key.clone()).await.map_err(|e| client_err(&e))? else {
                return Ok(false);
            };
            let (l, _) = dg::decode_lease(&key, &v)?;
            if !releasable(&l, tenant, namespace, &holder) {
                return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
            }
            txn.delete(key.clone()).await.map_err(|e| client_err(&e))?;
            Ok::<_, MdError>(true)
        }
        .await;
        match r {
            Ok(true) => txn.commit().await.map(|_| ()).map_err(|e| client_err(&e)),
            Ok(false) => {
                let _ = txn.rollback().await;
                Ok(())
            }
            Err(e) => {
                let _ = txn.rollback().await;
                Err(e)
            }
        }
    }

    /// One renewal (the first one registers): §3.14 steps 1-2.
    ///
    /// # Errors
    /// `MD_LEASE_FENCED` for a fenced or vanished lease (the broker refuses new transactions until a later renewal
    /// registers a fresh lease); `MD_SNAPSHOT_TOO_OLD` for a registration at or below the SafePoint; the client's
    /// class otherwise (the lease lapses at its own bound).
    pub async fn renew(&self, client: &TransactionClient) -> Result<Renewed, MdError> {
        let sent = Instant::now();
        let mut txn = client
            .begin_with_options(optimistic())
            .await
            .map_err(|e| client_err(&e))?;
        let r = self.renew_in(&mut txn).await;
        let out = match r {
            Ok(out) => match txn.commit().await {
                Ok(_) => out,
                Err(e) => return Err(client_err(&e)),
            },
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        };
        let (renewed, sp, lease_id) = out;
        let mut s = self.st();
        // only one renewal runs at a time (the keeper thread); a lease rotated meanwhile is not the one renewed
        if s.lease_id == lease_id {
            s.registered = true;
            s.fenced = false;
            s.valid_until = Some(sent + GcConfig::holder_stop(self.cfg.broker_ttl));
        }
        s.safe_point = s.safe_point.max(sp);
        Ok(renewed)
    }

    async fn renew_in(&self, txn: &mut Transaction) -> Result<(Renewed, u64, [u8; 16]), MdError> {
        let t = txn.start_timestamp().version();
        let protected = self.active.protected(t);
        let t_ms = physical_ms(t);
        let (lease_id, instance, registered) = {
            let s = self.st();
            (s.lease_id, s.instance.clone(), s.registered)
        };
        let key = dg::lease_key(&lease_id)?;
        let sp_key = dg::safe_point_key()?;
        let sp = match txn.get(sp_key.clone()).await.map_err(|e| client_err(&e))? {
            Some(v) => dg::decode_record::<SafePoint>(&sp_key, &v)?.0.safe_point_ts,
            None => 0,
        };
        let stored = txn.get(key.clone()).await.map_err(|e| client_err(&e))?;
        let (lease, rev, out) = match (stored, registered) {
            // an unregistered holder finding its own row: its registration committed though the answer was lost (the
            // id is this process's random MvccLeaseId and the holder its random instance, so the row is this one's)
            (Some(v), _) => {
                let (mut l, rev) = dg::decode_lease(&key, &v)?;
                if l.holder_instance.as_ref() != Some(&instance)
                    || l.lease_state()? != LeaseState::Active
                {
                    // SEAM-03 INV-MD-24: a fenced holder fails explicitly and never continues the old lease
                    return Err(self.fence_and_rotate("lease not Active or not this holder's"));
                }
                l.protected_ts = protected;
                l.expires_at_tso_ms = t_ms.saturating_add(GcConfig::ms(self.cfg.broker_ttl));
                (
                    l,
                    rev + 1,
                    Renewed::Renewed {
                        protected_ts: protected,
                    },
                )
            }
            (None, false) => {
                // SEAM-03 INV-MD-21: registration reads SafePoint and refuses a timestamp it already passed
                if protected <= sp {
                    return Err(too_old());
                }
                let re_key = dg::registration_epoch_key()?;
                let (counter, re_rev) =
                    match txn.get(re_key.clone()).await.map_err(|e| client_err(&e))? {
                        Some(v) => {
                            let (r, rev) = dg::decode_record::<RegistrationEpoch>(&re_key, &v)?;
                            (r.counter, rev)
                        }
                        None => (0, 0),
                    };
                let next = RegistrationEpoch {
                    counter: counter.checked_add(1).ok_or_else(unavailable)?,
                };
                txn.put(
                    re_key.clone(),
                    dg::encode_record(&re_key, &next, re_rev + 1)?,
                )
                .await
                .map_err(|e| client_err(&e))?;
                let l = ProtectedTimestampLease {
                    lease_id: lease_id.to_vec(),
                    owner_scope: OwnerScopeKind::Deployment as i32,
                    kind: LeaseKind::BrokerInstance as i32,
                    protected_ts: protected,
                    registered_ts: t,
                    expires_at_tso_ms: t_ms.saturating_add(GcConfig::ms(self.cfg.broker_ttl)),
                    holder_instance: Some(instance.clone()),
                    holder_epoch: 1,
                    state: LeaseState::Active as i32,
                    ..ProtectedTimestampLease::default()
                };
                (
                    l,
                    1,
                    Renewed::Registered {
                        protected_ts: protected,
                    },
                )
            }
            (None, true) => {
                // a registered lease that vanished: never guess, fail closed
                return Err(self.fence_and_rotate("registered lease row is gone"));
            }
        };
        txn.put(key.clone(), dg::encode_record(&key, &lease, rev)?)
            .await
            .map_err(|e| client_err(&e))?;
        Ok((out, sp, lease_id))
    }
}

// ------------------------------------------------------------------------------------------------------------------
// Coordinator

#[derive(Default)]
struct CoordState {
    epoch: Option<u64>,
    valid_until: Option<Instant>,
    last_cycle: Option<Instant>,
    last_outcome: Option<GcCallOutcome>,
    /// The highest safe point the GC facility was called with by this coordinator.
    gc_called: u64,
}

/// What one coordinator tick did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tick {
    /// Another instance holds the coordinator lease.
    NotCoordinator,
    /// Coordinator, but no advancement was due.
    Held { epoch: u64 },
    /// An advancement committed (`safe_point` may equal the old one) and the GC call ran or was not needed.
    Advanced {
        epoch: u64,
        safe_point: u64,
        fenced: usize,
        gc: Option<GcCallOutcome>,
        /// Fenced lease rows this cycle's sweep deleted.
        swept: usize,
    },
    /// Advancement paused: the reason, never a guess.
    Paused(&'static str),
}

/// The one fenced GC coordinator of the deployment (§3.14 steps 3-5). Any broker instance may run one; at most one
/// holds the GcCoordinatorLease epoch at a time.
pub struct GcCoordinator {
    instance: InstanceRef,
    state: Mutex<CoordState>,
    cfg: GcConfig,
}

impl GcCoordinator {
    /// A coordinator campaigning as `instance` (the broker lease's).
    #[must_use]
    pub fn new(instance: InstanceRef, cfg: GcConfig) -> Self {
        Self {
            instance,
            state: Mutex::new(CoordState::default()),
            cfg,
        }
    }

    fn st(&self) -> std::sync::MutexGuard<'_, CoordState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Ticks every [`GcConfig::coordinator_renew_every`]: hold the coordinator lease, and advance when a cycle is due.
    pub async fn tick(&self, client: &TransactionClient) -> Tick {
        match self.hold(client).await {
            Ok(Some(epoch)) => {
                let due = self
                    .st()
                    .last_cycle
                    .is_none_or(|t| t.elapsed() >= self.cfg.cycle);
                if !due {
                    return Tick::Held { epoch };
                }
                match self.advance(client, epoch).await {
                    Ok(t) => t,
                    Err(why) => {
                        tracing::warn!(why, "cp-019: MVCC safe-point advancement paused");
                        Tick::Paused(why)
                    }
                }
            }
            Ok(None) => Tick::NotCoordinator,
            Err(why) => {
                // SEAM-03 INV-MD-22: uncertainty about the coordinator lease pauses advancement
                let mut s = self.st();
                s.epoch = None;
                s.valid_until = None;
                drop(s);
                tracing::warn!(
                    why,
                    "cp-019: GC coordinator lease uncertain; advancement paused"
                );
                Tick::Paused(why)
            }
        }
    }

    /// Campaign for or renew the coordinator lease: `Some(epoch)` when this instance holds it after the commit.
    async fn hold(&self, client: &TransactionClient) -> Result<Option<u64>, &'static str> {
        let sent = Instant::now();
        let mut txn = client
            .begin_with_options(optimistic())
            .await
            .map_err(|_| "no TSO")?;
        let t_ms = physical_ms(txn.start_timestamp().version());
        let key = dg::coordinator_lease_key().map_err(|_| "key")?;
        let stored = match txn.get(key.clone()).await {
            Ok(v) => v,
            Err(_) => {
                let _ = txn.rollback().await;
                return Err("coordinator lease unreadable");
            }
        };
        let ttl = GcConfig::ms(self.cfg.coordinator_ttl);
        let next = match stored {
            None => Some((1, 1)),
            Some(v) => match dg::decode_record::<GcCoordinatorLease>(&key, &v) {
                Err(_) => {
                    let _ = txn.rollback().await;
                    return Err("coordinator lease malformed");
                }
                Ok((l, rev)) => {
                    if l.holder_instance.as_ref() == Some(&self.instance) {
                        Some((l.epoch, rev + 1))
                    } else if t_ms
                        > l.expires_at_tso_ms
                            .saturating_add(GcConfig::ms(self.cfg.grace))
                    {
                        Some((l.epoch.checked_add(1).ok_or("epoch overflow")?, rev + 1))
                    } else {
                        None
                    }
                }
            },
        };
        let Some((epoch, rev)) = next else {
            let _ = txn.rollback().await;
            let mut s = self.st();
            s.epoch = None;
            s.valid_until = None;
            return Ok(None);
        };
        let body = GcCoordinatorLease {
            holder_instance: Some(self.instance.clone()),
            epoch,
            expires_at_tso_ms: t_ms.saturating_add(ttl),
        };
        let v = dg::encode_record(&key, &body, rev).map_err(|_| "encode")?;
        if txn.put(key, v).await.is_err() || txn.commit().await.is_err() {
            let _ = txn.rollback().await;
            return Err("coordinator lease write failed");
        }
        let mut s = self.st();
        s.epoch = Some(epoch);
        s.valid_until = Some(sent + GcConfig::holder_stop(self.cfg.coordinator_ttl));
        Ok(Some(epoch))
    }

    /// Real-TiKV scenarios only: one advancement as if this instance held `epoch`, skipping the lease hold (the
    /// lost-epoch DENY: a coordinator that still believes it holds an epoch another instance took never writes).
    ///
    /// # Errors
    /// The reason the advancement paused.
    #[cfg(any(test, feature = "test-doubles"))]
    pub async fn advance_for_test(
        &self,
        client: &TransactionClient,
        epoch: u64,
    ) -> Result<Tick, &'static str> {
        {
            let mut s = self.st();
            s.epoch = Some(epoch);
            s.valid_until = Some(Instant::now() + Duration::from_secs(60));
        }
        self.advance(client, epoch).await
    }

    /// One advancement (§3.14 step 3), then the fencing of expired leases (step 4) and the GC call.
    async fn advance(&self, client: &TransactionClient, epoch: u64) -> Result<Tick, &'static str> {
        // SEAM-03 INV-MD-20 OD-MD-35: never advance under a history inside the snapshot hold bound
        self.cfg.check()?;
        if !self.st().valid_until.is_some_and(|t| Instant::now() < t) {
            return Err("coordinator lease not current");
        }
        let mut txn = client
            .begin_with_options(optimistic())
            .await
            .map_err(|_| "no TSO")?;
        let r = self.advance_in(&mut txn, epoch).await;
        let (sp, old, expired) = match r {
            Ok(x) => x,
            Err(why) => {
                let _ = txn.rollback().await;
                if why == TOO_MANY_LEASES {
                    // the one pause the sweep itself can end: Fenced rows filling the lease range
                    self.sweep_logged(client, epoch).await;
                }
                return Err(why);
            }
        };
        // SEAM-03 INV-MD-22: the GC facility is called only after the advancement committed
        if txn.commit().await.is_err() {
            let _ = txn.rollback().await;
            return Err("advancement commit failed or undetermined");
        }
        self.st().last_cycle = Some(Instant::now());
        let fenced = if expired.is_empty() {
            0
        } else {
            self.fence(client, epoch, &expired)
                .await
                .unwrap_or_else(|why| {
                    tracing::warn!(
                        why,
                        "cp-019: fencing of expired MVCC leases did not commit; next cycle retries"
                    );
                    0
                })
        };
        let gc = if sp > self.st().gc_called {
            let outcome = match client.gc(Timestamp::from_version(sp)).await {
                Ok(true) => GcCallOutcome::Ok,
                Ok(false) => GcCallOutcome::PdNewer,
                Err(e) => {
                    tracing::warn!(error = %e, "cp-019: the GC call failed; the next advancement calls again");
                    GcCallOutcome::Failed
                }
            };
            let mut s = self.st();
            s.last_outcome = Some(outcome);
            if outcome != GcCallOutcome::Failed {
                s.gc_called = sp;
            }
            Some(outcome)
        } else {
            None
        };
        if sp > old {
            tracing::info!(
                safe_point = sp,
                physical_ms = physical_ms(sp),
                epoch,
                "cp-019: MVCC safe point advanced"
            );
        }
        let swept = self.sweep_logged(client, epoch).await;
        Ok(Tick::Advanced {
            epoch,
            safe_point: sp,
            fenced,
            gc,
            swept,
        })
    }

    /// [`Self::sweep`], with a failure logged and counted as 0 (the next cycle sweeps again).
    async fn sweep_logged(&self, client: &TransactionClient, epoch: u64) -> usize {
        match self.sweep(client, epoch).await {
            Ok(n) => {
                if n > 0 {
                    tracing::info!(
                        deleted = n,
                        "cp-019: Fenced MVCC lease rows past their retention deleted"
                    );
                }
                n
            }
            Err(why) => {
                tracing::warn!(
                    why,
                    "cp-019: the Fenced-lease sweep did not commit; next cycle retries"
                );
                0
            }
        }
    }

    /// §3.14 "Fenced --> [*]": deletes up to [`SWEEP_BATCH`] Fenced lease rows past `grace + min_mvcc_history` from
    /// their expiry ([`sweepable`]), in a transaction of its own that guards the coordinator epoch (a lost epoch never
    /// deletes). A Fenced row is already excluded from every advancement, so this never lowers protection.
    async fn sweep(&self, client: &TransactionClient, epoch: u64) -> Result<usize, &'static str> {
        let mut txn = client
            .begin_with_options(optimistic())
            .await
            .map_err(|_| "no TSO")?;
        let r = async {
            let t_ms = physical_ms(txn.start_timestamp().version());
            self.guard_epoch(&mut txn, epoch, t_ms).await?;
            let (lo, hi) = dg::lease_range().map_err(|_| "key")?;
            let rows: Vec<(Vec<u8>, Vec<u8>)> = txn
                .scan(Key::from(lo)..Key::from(hi), MAX_LEASES + 1)
                .await
                .map_err(|_| "lease scan failed")?
                .map(|tikv_client::KvPair(k, v)| (Vec::<u8>::from(k), v))
                .collect();
            let keep = GcConfig::ms(self.cfg.grace)
                .saturating_add(GcConfig::ms(self.cfg.min_mvcc_history));
            let doomed = sweepable(&rows, t_ms, keep);
            for k in &doomed {
                txn.delete(k.clone())
                    .await
                    .map_err(|_| "lease delete failed")?;
            }
            Ok::<usize, &'static str>(doomed.len())
        }
        .await;
        match r {
            Ok(0) => {
                // nothing to delete: do not rewrite the coordinator lease for nothing
                let _ = txn.rollback().await;
                Ok(0)
            }
            Ok(n) => {
                if txn.commit().await.is_err() {
                    let _ = txn.rollback().await;
                    return Err("sweep commit failed");
                }
                Ok(n)
            }
            Err(why) => {
                let _ = txn.rollback().await;
                Err(why)
            }
        }
    }

    /// Rewrites the coordinator lease unchanged but for its revision, after checking this instance holds `epoch` at
    /// the transaction's timestamp: a campaign that commits after this transaction began conflicts with it, so a lost
    /// epoch never writes (§3.14 step 3 "guards its epoch").
    async fn guard_epoch(
        &self,
        txn: &mut Transaction,
        epoch: u64,
        t_ms: u64,
    ) -> Result<(), &'static str> {
        let key = dg::coordinator_lease_key().map_err(|_| "key")?;
        let v = txn
            .get(key.clone())
            .await
            .map_err(|_| "coordinator lease unreadable")?
            .ok_or("coordinator lease absent")?;
        let (l, rev) = dg::decode_record::<GcCoordinatorLease>(&key, &v)
            .map_err(|_| "coordinator lease malformed")?;
        if l.holder_instance.as_ref() != Some(&self.instance)
            || l.epoch != epoch
            || t_ms > l.expires_at_tso_ms
        {
            return Err("coordinator epoch lost");
        }
        let v = dg::encode_record(&key, &l, rev + 1).map_err(|_| "encode")?;
        txn.put(key, v)
            .await
            .map_err(|_| "coordinator lease write failed")
    }

    async fn advance_in(
        &self,
        txn: &mut Transaction,
        epoch: u64,
    ) -> Result<(u64, u64, Vec<[u8; 16]>), &'static str> {
        let t = txn.start_timestamp().version();
        let t_ms = physical_ms(t);
        self.guard_epoch(txn, epoch, t_ms).await?;
        let (lo, hi, limit) = lease_scan_bounds().map_err(|_| "key")?;
        let rows = txn
            .scan(Key::from(lo)..Key::from(hi), limit)
            .await
            .map_err(|_| "lease scan failed")?
            .map(|tikv_client::KvPair(k, v)| (Vec::<u8>::from(k), v));
        // SEAM-03 INV-MD-20: an unreadable lease could be protecting anything; never advance past it
        let leases = decode_lease_rows(rows).map_err(|e| match e {
            LeaseRowsError::TooMany => TOO_MANY_LEASES,
            LeaseRowsError::Malformed(_) => "a lease is malformed",
        })?;
        let grace = GcConfig::ms(self.cfg.grace);
        let mut min_protected = u64::MAX;
        let mut expired = Vec::new();
        for l in leases {
            match l.lease_state().map_err(|_| "a lease is malformed")? {
                LeaseState::Active | LeaseState::Expired => {
                    min_protected = min_protected.min(l.protected_ts);
                    if t_ms > l.expires_at_tso_ms.saturating_add(grace) {
                        let id: [u8; 16] =
                            l.lease_id.as_slice().try_into().map_err(|_| "lease id")?;
                        expired.push(id);
                    }
                }
                LeaseState::Fenced | LeaseState::Released | LeaseState::Unspecified => {}
            }
        }
        let history = ts_at_ms(t_ms.saturating_sub(GcConfig::ms(self.cfg.min_mvcc_history)));
        let candidate = min_protected.saturating_sub(1).min(history);
        let sp_key = dg::safe_point_key().map_err(|_| "key")?;
        let (old, sp_rev) = match txn
            .get(sp_key.clone())
            .await
            .map_err(|_| "safe point unreadable")?
        {
            Some(v) => {
                let (s, rev) = dg::decode_record::<SafePoint>(&sp_key, &v)
                    .map_err(|_| "safe point malformed")?;
                (s.safe_point_ts, rev)
            }
            None => (0, 0),
        };
        // SEAM-03 INV-MD-20: monotonic, and strictly below every protected timestamp
        let sp = old.max(candidate);
        if sp == 0 {
            return Err("nothing to protect below yet");
        }
        if sp > old {
            let body = SafePoint {
                safe_point_ts: sp,
                coordinator_epoch: epoch,
                advanced_at_ns: pd_ns(t),
                last_gc_call_outcome: self.st().last_outcome.unwrap_or(GcCallOutcome::NoneYet)
                    as i32,
            };
            let v = dg::encode_record(&sp_key, &body, sp_rev + 1).map_err(|_| "encode")?;
            txn.put(sp_key, v)
                .await
                .map_err(|_| "safe point write failed")?;
            // registration and advancement always conflict and serialise
            let re_key = dg::registration_epoch_key().map_err(|_| "key")?;
            let (counter, re_rev) = match txn
                .get(re_key.clone())
                .await
                .map_err(|_| "registration epoch unreadable")?
            {
                Some(v) => {
                    let (r, rev) = dg::decode_record::<RegistrationEpoch>(&re_key, &v)
                        .map_err(|_| "registration epoch malformed")?;
                    (r.counter, rev)
                }
                None => (0, 0),
            };
            let next = RegistrationEpoch {
                counter: counter
                    .checked_add(1)
                    .ok_or("registration epoch overflow")?,
            };
            let v = dg::encode_record(&re_key, &next, re_rev + 1).map_err(|_| "encode")?;
            txn.put(re_key, v)
                .await
                .map_err(|_| "registration epoch write failed")?;
        }
        Ok((sp, old, expired))
    }

    /// §3.14 step 4: each lease in `ids` still Active and past `expires_at + grace` is written Fenced, in a transaction
    /// of its own that guards the coordinator epoch; a renewal of the same lease conflicts with it.
    async fn fence(
        &self,
        client: &TransactionClient,
        epoch: u64,
        ids: &[[u8; 16]],
    ) -> Result<usize, &'static str> {
        let mut txn = client
            .begin_with_options(optimistic())
            .await
            .map_err(|_| "no TSO")?;
        let r = async {
            let t_ms = physical_ms(txn.start_timestamp().version());
            self.guard_epoch(&mut txn, epoch, t_ms).await?;
            let grace = GcConfig::ms(self.cfg.grace);
            let mut n = 0;
            for id in ids {
                let key = dg::lease_key(id).map_err(|_| "key")?;
                let Some(v) = txn.get(key.clone()).await.map_err(|_| "lease unreadable")? else {
                    continue;
                };
                let (mut l, rev) =
                    dg::decode_lease(&key, &v).map_err(|_| "a lease is malformed")?;
                let state = l.lease_state().map_err(|_| "a lease is malformed")?;
                if matches!(state, LeaseState::Active | LeaseState::Expired)
                    && t_ms > l.expires_at_tso_ms.saturating_add(grace)
                {
                    l.state = LeaseState::Fenced as i32;
                    let v = dg::encode_record(&key, &l, rev + 1).map_err(|_| "encode")?;
                    txn.put(key, v).await.map_err(|_| "lease write failed")?;
                    n += 1;
                }
            }
            Ok::<usize, &'static str>(n)
        }
        .await;
        match r {
            Ok(n) => {
                if txn.commit().await.is_err() {
                    let _ = txn.rollback().await;
                    return Err("fence commit failed");
                }
                if n > 0 {
                    tracing::warn!(
                        fenced = n,
                        "cp-019: expired MVCC leases fenced; the next advancement excludes them"
                    );
                }
                Ok(n)
            }
            Err(why) => {
                let _ = txn.rollback().await;
                Err(why)
            }
        }
    }
}

#[cfg(test)]
#[path = "gc_safepoint_tests.rs"]
mod tests;
