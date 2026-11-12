//! D37 key layout K-1 (operator ruling q50; XO ruling of 8 November 2026): a single-format cut-over. A broker built
//! with K1 reads and writes the ObjectGroup layout (`0xE7`) only, so it must never serve a store a pre-K1 broker wrote:
//! there is no converter and no legacy reader ([ARCH] MVP §20 L1458). The deployment's layout is recorded once, in
//! the DeploymentDescriptor `0x01` body, and checked before anything is served:
//!
//! - the served layout ([`METADATA_LAYOUT_GROUPED`], 3 since D37 K2) recorded: serve; S6.28 step 2 adds layout 4
//!   ([`METADATA_LAYOUT_HEAD_GROUPED`]: layout 3 with ObjectHead rows in their object group, `head_place.rs`), chosen
//!   by storage's `object_meta_head_in_group` key on an empty store and never served as the other ([`Want`]);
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
use crate::head_place::{METADATA_LAYOUT_HEAD_GROUPED, Placement};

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
    /// S6.28 step 2: a served layout is recorded, but not the one this start asked for (the
    /// `object_meta_head_in_group` key never converts a store: layouts 3 and 4 store heads at different keys).
    Mismatch { recorded: u32, want: u32 },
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
                "metadata layout {l} is recorded; this build serves only layouts {METADATA_LAYOUT_GROUPED} and \
                 {METADATA_LAYOUT_HEAD_GROUPED}: re-seed this store"
            ),
            Self::Mismatch { recorded, want } => write!(
                f,
                "metadata layout {recorded} is recorded but this start asks for layout {want} \
                 (object_meta_head_in_group): set the key to match the store, or re-seed it"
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

/// Which served layout a caller of the check accepts (S6.28 step 2: layout 3, or 4 with heads in their group).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Want {
    /// Storage's start: exactly this placement's layout, recorded now on an empty store.
    Exactly(Placement),
    /// The bed seed tools, which write no ObjectHead row: either served layout; `fresh`'s on an empty store.
    Any { fresh: Placement },
}

/// The K-1 check inside the caller's transaction (the caller commits), as the bed seed tools ran it before S6.28
/// step 2: [`check_in_as`] with `Want::Any` and layout 3 on an empty store.
///
/// # Errors
/// The [`LayoutRefusal`]: the caller refuses to seed.
pub async fn check_in<S: LayoutStore>(s: &mut S) -> Result<LayoutGate, LayoutRefusal> {
    check_in_as(
        s,
        Want::Any {
            fresh: Placement::PLAIN,
        },
    )
    .await
    .map(|(g, _)| g)
}

/// The K-1 check inside the caller's transaction (the caller commits). A store that may serve gets `Ok` with the
/// placement its recorded layout stores heads by; with [`LayoutGate::RecordedNow`] the caller's commit records it.
///
/// # Errors
/// The [`LayoutRefusal`]: the caller refuses to start (storage) or to seed (the bed tools).
pub async fn check_in_as<S: LayoutStore>(
    s: &mut S,
    want: Want,
) -> Result<(LayoutGate, Placement), LayoutRefusal> {
    let key = dg::deployment_descriptor_key().map_err(|e| LayoutRefusal::Store(e.into()))?;
    if let Some(v) = s.get(&key).await.map_err(LayoutRefusal::Store)? {
        let (d, _) = dg::decode_record::<DeploymentDescriptor>(&key, &v)
            .map_err(|e| LayoutRefusal::Store(e.into()))?;
        // D37 K-1: a broker never reads a store of another layout as grouped; S6.28 step 2: nor a layout-3 store's
        // heads as grouped, or a layout-4 store's as plain
        let recorded = d.metadata_layout;
        let place = Placement::of_layout(recorded).ok_or(LayoutRefusal::Layout(recorded))?;
        return match want {
            Want::Exactly(w) if w != place => Err(LayoutRefusal::Mismatch {
                recorded,
                want: w.layout(),
            }),
            _ => Ok((LayoutGate::Recorded, place)),
        };
    }
    let (lo, hi) = NAMESPACE_DOMAINS;
    if s.any_in(&lo, &hi).await.map_err(LayoutRefusal::Store)? {
        return Err(LayoutRefusal::PreK1Store);
    }
    let place = match want {
        Want::Exactly(p) | Want::Any { fresh: p } => p,
    };
    let d = DeploymentDescriptor {
        metadata_layout: place.layout(),
    };
    let v = dg::encode_record(&key, &d, 1).map_err(|e| LayoutRefusal::Store(e.into()))?;
    s.insert(key, v).await.map_err(LayoutRefusal::Store)?;
    Ok((LayoutGate::RecordedNow, place))
}

impl TikvAuthority {
    /// The K-1 check in a transaction of its own, before this broker serves anything, asking for layout 3.
    ///
    /// # Errors
    /// The [`LayoutRefusal`]; the host refuses to start.
    pub async fn check_metadata_layout(&self) -> Result<LayoutGate, LayoutRefusal> {
        self.check_metadata_layout_as(Placement::PLAIN).await
    }

    /// The K-1 check in a transaction of its own, before this broker serves anything (storage's start): the recorded
    /// layout must be `want`'s (recorded now on an empty store). On success this authority stores heads by it.
    ///
    /// # Errors
    /// The [`LayoutRefusal`]; the host refuses to start.
    pub async fn check_metadata_layout_as(
        &self,
        want: Placement,
    ) -> Result<LayoutGate, LayoutRefusal> {
        let mut txn = self
            .client()
            .begin_optimistic()
            .await
            .map_err(|e| LayoutRefusal::Store(map_client_error(&e, None)))?;
        match check_in_as(&mut txn, Want::Exactly(want)).await {
            Ok((g, place)) => {
                if let Err(e) = txn.commit().await {
                    let _ = txn.rollback().await;
                    return Err(LayoutRefusal::Store(map_client_error(&e, None)));
                }
                // S6.28 step 2: every transaction and snapshot from here on stores heads by the recorded layout
                self.set_placement(place);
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
