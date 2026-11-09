//! D37 key layout K-1 (operator ruling q50; XO ruling of 8 November 2026): a single-format cut-over. A broker built
//! with K1 reads and writes the ObjectGroup layout (`0xE7`) only, so it must never serve a store a pre-K1 broker wrote:
//! there is no converter and no legacy reader ([ARCH] MVP §20 L1458). The deployment's layout is recorded once, in
//! the DeploymentDescriptor `0x01` body, and checked before anything is served:
//!
//! - the served layout ([`METADATA_LAYOUT_GROUPED`], 3 since D37 K2) recorded: serve;
//! - any other layout recorded (K1's 2 among them: plain page and directory rows, no RecordOwner intents): refuse to
//!   start;
//! - nothing recorded and the namespace domain (`0x30`, and restore staging `0x31`) empty: record the served layout,
//!   serve;
//! - nothing recorded and any namespace-domain key present (a store written before K1): refuse to start.
//!
//! The same check runs inside the bed seed tools' transactions, which write namespace keys before storage first
//! starts. A refused store is re-seeded (`bed-meta.py reset`), never read as grouped.

use std::fmt;
use std::future::Future;

use nv_stx_metadata::authority::MdError;
use nv_stx_metadata::records::deployment_gc::{
    self as dg, DeploymentDescriptor, METADATA_LAYOUT_GROUPED,
};

use crate::authority::{TikvAuthority, map_client_error};

/// Every namespace-domain key (`01 30 …`) and restore-staging key (`01 31 …`) lies in `[01 30, 01 32)`.
const NAMESPACE_DOMAINS: ([u8; 2], [u8; 2]) = ([0x01, 0x30], [0x01, 0x32]);

/// What the check found on a store it lets serve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutGate {
    /// The served layout was already recorded.
    Recorded,
    /// The store had no namespace-domain key; this transaction recorded the served layout.
    RecordedNow,
}

/// Why a store is refused. A refused store never serves.
#[derive(Debug)]
pub enum LayoutRefusal {
    /// Namespace-domain keys with no recorded layout: written by a broker before K1.
    PreK1Store,
    /// Another layout is recorded.
    Layout(u32),
    /// The descriptor is unreadable or the store failed (its class).
    Store(MdError),
}

impl fmt::Display for LayoutRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PreK1Store => f.write_str(
                "metadata layout: namespace records but no recorded layout (written before the D37 key layout): \
                 re-seed this store",
            ),
            Self::Layout(l) => write!(
                f,
                "metadata layout {l} is recorded; this build serves only layout {METADATA_LAYOUT_GROUPED}: re-seed \
                 this store"
            ),
            Self::Store(e) => write!(f, "metadata layout: unreadable ({})", e.code()),
        }
    }
}

impl LayoutRefusal {
    /// As an error for a caller that answers [`MdError`] (the bed seed tools): a store failure keeps its class; a
    /// refused layout is `ERR_INTERNAL`, logged once here with its cause and fix.
    pub fn into_md(self) -> MdError {
        match self {
            Self::Store(e) => e,
            r => {
                tracing::error!(cause = %r, "cp-019: metadata layout refused");
                nv_stx_errors::NvStxError::builder(nv_stx_errors::err::ERR_INTERNAL).build()
            }
        }
    }
}

/// The store operations the check needs: TiKV's transaction, or an in-memory double in tests.
pub trait LayoutStore {
    /// The stored value at `key`, read in this transaction.
    ///
    /// # Errors
    /// The store's failure class.
    fn get(&mut self, key: &[u8]) -> impl Future<Output = Result<Option<Vec<u8>>, MdError>>;
    /// Whether any key lies in `[start, end)`, read in this transaction.
    ///
    /// # Errors
    /// The store's failure class.
    fn any_in(&mut self, start: &[u8], end: &[u8]) -> impl Future<Output = Result<bool, MdError>>;
    /// Inserts `value` at `key`; a key that already exists fails the transaction.
    ///
    /// # Errors
    /// The store's failure class.
    fn insert(&mut self, key: Vec<u8>, value: Vec<u8>)
    -> impl Future<Output = Result<(), MdError>>;
}

impl LayoutStore for tikv_client::Transaction {
    async fn get(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>, MdError> {
        tikv_client::Transaction::get(self, key.to_vec())
            .await
            .map_err(|e| map_client_error(&e, None))
    }
    async fn any_in(&mut self, start: &[u8], end: &[u8]) -> Result<bool, MdError> {
        let mut rows = tikv_client::Transaction::scan_keys(self, start.to_vec()..end.to_vec(), 1)
            .await
            .map_err(|e| map_client_error(&e, None))?;
        Ok(rows.next().is_some())
    }
    async fn insert(&mut self, key: Vec<u8>, value: Vec<u8>) -> Result<(), MdError> {
        tikv_client::Transaction::insert(self, key, value)
            .await
            .map_err(|e| map_client_error(&e, None))
    }
}

/// The K-1 check inside the caller's transaction (the caller commits). A store that may serve gets
/// `Ok`; with [`LayoutGate::RecordedNow`] the caller's commit records the served layout.
///
/// # Errors
/// The [`LayoutRefusal`]: the caller refuses to start (storage) or to seed (the bed tools).
pub async fn check_in<S: LayoutStore>(s: &mut S) -> Result<LayoutGate, LayoutRefusal> {
    let key = dg::deployment_descriptor_key().map_err(|e| LayoutRefusal::Store(e.into()))?;
    if let Some(v) = s.get(&key).await.map_err(LayoutRefusal::Store)? {
        let (d, _) = dg::decode_record::<DeploymentDescriptor>(&key, &v)
            .map_err(|e| LayoutRefusal::Store(e.into()))?;
        // D37 K-1: a broker never reads a store of another layout as grouped
        return if d.metadata_layout == METADATA_LAYOUT_GROUPED {
            Ok(LayoutGate::Recorded)
        } else {
            Err(LayoutRefusal::Layout(d.metadata_layout))
        };
    }
    let (lo, hi) = NAMESPACE_DOMAINS;
    if s.any_in(&lo, &hi).await.map_err(LayoutRefusal::Store)? {
        return Err(LayoutRefusal::PreK1Store);
    }
    let d = DeploymentDescriptor {
        metadata_layout: METADATA_LAYOUT_GROUPED,
    };
    let v = dg::encode_record(&key, &d, 1).map_err(|e| LayoutRefusal::Store(e.into()))?;
    s.insert(key, v).await.map_err(LayoutRefusal::Store)?;
    Ok(LayoutGate::RecordedNow)
}

impl TikvAuthority {
    /// The K-1 check in a transaction of its own, before this broker serves anything (storage's start).
    ///
    /// # Errors
    /// The [`LayoutRefusal`]; the host refuses to start.
    pub async fn check_metadata_layout(&self) -> Result<LayoutGate, LayoutRefusal> {
        let mut txn = self
            .client()
            .begin_optimistic()
            .await
            .map_err(|e| LayoutRefusal::Store(map_client_error(&e, None)))?;
        match check_in(&mut txn).await {
            Ok(g) => {
                if let Err(e) = txn.commit().await {
                    let _ = txn.rollback().await;
                    return Err(LayoutRefusal::Store(map_client_error(&e, None)));
                }
                Ok(g)
            }
            Err(r) => {
                let _ = txn.rollback().await;
                Err(r)
            }
        }
    }
}

#[cfg(test)]
#[path = "layout_tests.rs"]
mod tests;
