//! The cluster's one metadata-member roll lease (OQ-D0-17 (B) slice 3, pilot review HIGH-2): the infrastructure
//! MetaRollLease `0x25` record (`nv_stx_metadata::records::meta_roll_lease`), read and written only here, for the
//! broker's member-roll call (`BrokerCall::MetaRoll` hold and resume) on behalf of the agent's MetaRoll role. The agent
//! holds no meta-plane credential (SEAM-13 INV-ID-25): it only names its roll (the holder, its operation ID).
//!
//! - **Hold** ([`RollLease::hold`]): one optimistic transaction reads the row and, per
//!   `nv_stx_metadata::records::meta_roll_lease::lease_step`, writes `{holder, member, expires_at_ms: now + TTL}` when it
//!   is absent, expired or already the holder's; another holder's live lease answers `false` and writes nothing. Two
//!   concurrent takers both write the key, so at most one commits (the other's commit conflicts and is an error, never a
//!   lease). `now` is the transaction's PD TSO physical milliseconds, never a host clock.
//! - **Release** ([`RollLease::release`]): one optimistic transaction deletes the row only when the holder holds it;
//!   another holder's row is never touched.
//! - **TTL** ([`ROLL_LEASE_TTL`]): longer than a roll's drain, activation, restart and readiness bounds together (the
//!   gate renews it immediately before the restart), so a live roll never loses it; a dead holder blocks the next roll
//!   for at most the TTL.
//! - **Failure.** Every failure (the broker's GC lease refusing the transaction, a client error, a conflict, a row that
//!   does not decode, the deadline) is an error, never a lease: the roll's gate then refuses (fail closed).

use std::sync::Arc;
use std::time::{Duration, Instant};

use nv_stx_metadata::records::meta_roll_lease::{
    LeaseStep, decode_meta_roll_lease, encode_meta_roll_lease, lease_step, meta_roll_lease_key,
    releases,
};
use tikv_client::{CheckLevel, TimestampExt, Transaction, TransactionClient, TransactionOptions};

/// How long a taken or renewed lease stays live: past a roll's drain (120 s), readiness (300 s) and resume bounds
/// together with the helper's activation and restart.
pub const ROLL_LEASE_TTL: Duration = Duration::from_secs(600);

/// The logical bits of a TiKV timestamp (OD-MD-16).
const LOGICAL_BITS: u32 = 18;

/// The cluster roll lease: CP-019's TiKV record in the product, a double in tests.
pub trait RollLease: Send + Sync {
    /// Takes or renews the lease for `holder` restarting `member` (module docs, "Hold"), by `deadline` (blocking):
    /// whether `holder` holds it after.
    ///
    /// # Errors
    /// Any failure (module docs, "Failure").
    fn hold(&self, holder: &[u8; 16], member: &str, deadline: Instant) -> Result<bool, String>;

    /// Releases `holder`'s lease (module docs, "Release"), by `deadline` (blocking).
    ///
    /// # Errors
    /// Any failure (module docs, "Failure").
    fn release(&self, holder: &[u8; 16], deadline: Instant) -> Result<(), String>;
}

/// The lease over CP-019's own TiKV client, driven on `rt` from the broker's blocking roll call.
pub struct TikvRollLease {
    client: TransactionClient,
    rt: tokio::runtime::Handle,
    gc: Option<Arc<crate::gc_safepoint::BrokerLease>>,
    ttl: Duration,
}

impl TikvRollLease {
    /// The lease over `client`, its transactions run on `rt` (never from one of `rt`'s own async tasks).
    #[must_use]
    pub fn new(client: TransactionClient, rt: tokio::runtime::Handle) -> Self {
        Self {
            client,
            rt,
            gc: None,
            ttl: ROLL_LEASE_TTL,
        }
    }

    /// The same lease with its transactions registered in this broker's active set (SEAM-03 §3.14), when it has one.
    #[must_use]
    pub fn with_gc(mut self, gc: Option<Arc<crate::gc_safepoint::BrokerLease>>) -> Self {
        self.gc = gc;
        self
    }

    /// `f` on a fresh optimistic transaction, within `deadline`, registered in the active set first.
    fn run<T>(
        &self,
        deadline: Instant,
        f: impl AsyncFnOnce(&mut Transaction, u64) -> Result<T, String>,
    ) -> Result<T, String> {
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or("the roll lease call's deadline passed")?;
        self.rt.block_on(async {
            let once = async {
                // SEAM-03 INV-MD-21: registered in the active set (§3.14) before its timestamp is requested
                let active = match &self.gc {
                    Some(g) => Some(g.enter().map_err(|e| {
                        format!(
                            "the broker's GC lease refused the transaction ({})",
                            e.code().name().unwrap_or("?")
                        )
                    })?),
                    None => None,
                };
                let mut txn = self
                    .client
                    .begin_with_options(
                        TransactionOptions::new_optimistic().drop_check(CheckLevel::Warn),
                    )
                    .await
                    .map_err(|e| format!("begin: {e}"))?;
                let tso = txn.start_timestamp().version();
                if let Some(a) = &active {
                    a.started(tso);
                }
                match f(&mut txn, tso >> LOGICAL_BITS).await {
                    Ok(v) => Ok(v),
                    Err(e) => {
                        let _ = txn.rollback().await;
                        Err(e)
                    }
                }
            };
            tokio::time::timeout(left, once)
                .await
                .map_err(|_| "the roll lease call's deadline passed".to_owned())?
        })
    }
}

/// The stored lease and its revision (`None`, 0 when absent).
async fn read(
    txn: &mut Transaction,
    key: &[u8],
) -> Result<
    (
        Option<nv_stx_metadata::records::meta_roll_lease::MetaRollLease>,
        u64,
    ),
    String,
> {
    let stored = txn
        .get(key.to_vec())
        .await
        .map_err(|e| format!("get: {e}"))?;
    match stored {
        None => Ok((None, 0)),
        // SEAM-03 INV-MD-34: a row that does not decode is never overwritten or read as absent
        Some(b) => decode_meta_roll_lease(key, &b)
            .map(|(l, rev)| (Some(l), rev))
            .map_err(|_| "the roll lease row does not decode".to_owned()),
    }
}

impl RollLease for TikvRollLease {
    fn hold(&self, holder: &[u8; 16], member: &str, deadline: Instant) -> Result<bool, String> {
        let ttl_ms = u64::try_from(self.ttl.as_millis()).unwrap_or(u64::MAX);
        let held = self.run(deadline, async |txn: &mut Transaction, now_ms: u64| {
            let key = meta_roll_lease_key().map_err(|_| "the roll lease key".to_owned())?;
            let (stored, rev) = read(txn, &key).await?;
            match lease_step(stored.as_ref(), holder, member, now_ms, ttl_ms) {
                LeaseStep::Held => {
                    let _ = txn.rollback().await;
                    Ok(false)
                }
                LeaseStep::Write(l) => {
                    let v = encode_meta_roll_lease(&key, &l, rev.saturating_add(1))
                        .map_err(|_| "the roll lease does not encode".to_owned())?;
                    txn.put(key, v).await.map_err(|e| format!("put: {e}"))?;
                    // two takers both write the key: at most one commits
                    txn.commit().await.map_err(|e| format!("commit: {e}"))?;
                    Ok(true)
                }
            }
        })?;
        tracing::info!(
            f.held = held,
            f.member = %member,
            "cp019.meta_roll: cluster roll lease hold"
        );
        Ok(held)
    }

    fn release(&self, holder: &[u8; 16], deadline: Instant) -> Result<(), String> {
        let released = self.run(deadline, async |txn: &mut Transaction, _now_ms: u64| {
            let key = meta_roll_lease_key().map_err(|_| "the roll lease key".to_owned())?;
            let (stored, _) = read(txn, &key).await?;
            if !releases(stored.as_ref(), holder) {
                let _ = txn.rollback().await;
                return Ok(false);
            }
            txn.delete(key).await.map_err(|e| format!("delete: {e}"))?;
            txn.commit().await.map_err(|e| format!("commit: {e}"))?;
            Ok(true)
        })?;
        if released {
            tracing::info!("cp019.meta_roll: cluster roll lease released");
        }
        Ok(())
    }
}
