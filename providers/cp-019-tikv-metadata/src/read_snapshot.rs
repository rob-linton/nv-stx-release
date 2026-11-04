//! SEAM-03 0.24 §3.7b: CP-019's read-only snapshot of one read, `MetadataAuthority::read_snapshot`.
//!
//! - One timestamp: a `SnapshotSource` opens one raw snapshot, at the caller's `at` or at one fresh TSO
//!   (`TikvAuthority`: `client.current_timestamp()` then `client.snapshot(ts, ..)`, the same code its LB adapter's
//!   `PolicyStateStore::snapshot` runs, so the two read paths share one mechanism; open PR #587's `ResolveRead` reads
//!   through that port too).
//! - Read-only: the raw snapshot is a [`PolicySnapshot`], which has no write, lock or commit API, and
//!   [`ScopedSnapshot`] adds none.
//! - Typed keys under the snapshot's own scope: every key comes from `nv_stx_metadata::authority::snapshot_key`, which
//!   refuses a key outside the scope's header or the record's family before the store is asked (INV-MD-62).
//! - Raw bytes back, decoded here: every value goes through `authority::decode_record` (CRC, owner stamp against the
//!   key, family, schema, R8, R12) and the R9 self-key check before the caller sees a field (INV-MD-05). A missing key
//!   is `Ok(None)`; a store failure keeps its class (INV-MD-19).
//!
//! The scope and `at` checks run before the store is asked (`check_snapshot_open`): a non-`ObjectIo` scope is
//! `MD_SCOPE_VIOLATION`, `at = Some(0)` `MD_SNAPSHOT_TOO_OLD`, an expired deadline `MD_DEADLINE`. A `Some(at)` must be a
//! timestamp the request already holds and never one derived from client data; that is the caller's obligation, not a
//! check here (§3.7b), and the store's answer for an `at` below the GC safe point or above the current TSO is qualify
//! in M0 (`tikv-pd-fit`).
//!
//! The raw-key port (`SnapshotSource`) and `open` are crate-private: no crate outside CP-019 gets a raw-key read at
//! a timestamp of its choosing. The only public way in is `MetadataAuthority::read_snapshot`, and the only public
//! type is [`ScopedSnapshot`], which has private fields and reads typed keys only. Neither name is reachable from
//! another crate:
//!
//! ```compile_fail,E0603
//! use nv_stx_cp_019_tikv_metadata::read_snapshot::SnapshotSource;
//! ```
//!
//! ```compile_fail,E0603
//! use nv_stx_cp_019_tikv_metadata::read_snapshot::open;
//! ```
//!
//! while the public type is (the paired positive):
//!
//! ```
//! use nv_stx_cp_019_tikv_metadata::read_snapshot::ScopedSnapshot;
//! ```

use core::future::Future;
use std::time::Instant;

use nv_stx_errors::{NvStxError, md};
use nv_stx_metadata::authority::{
    MdError, MetadataScope, ReadSnapshot, RecordKey, SnapshotRecord, Versioned,
    check_snapshot_open, snapshot_key,
};

use crate::authority::decode_record;
use crate::lb_adapter::PolicySnapshot;

/// Opens raw read-only snapshots at one timestamp: `TikvAuthority` in production, an in-memory store in unit tests.
// SEAM-03 INV-MD-62: one snapshot is one timestamp; the port has no write, lock or commit, and is crate-private
pub(crate) trait SnapshotSource: Send + Sync {
    type Raw: PolicySnapshot;
    /// A raw snapshot at `at`, or at one fresh store timestamp for `None`, with the timestamp it reads at.
    ///
    /// # Errors
    /// The store's failure class (`MD_QUORUM_UNAVAILABLE`, …).
    fn raw_snapshot(
        &self,
        at: Option<u64>,
    ) -> impl Future<Output = Result<(u64, Self::Raw), MdError>> + Send;
}

/// A §3.7b `ReadSnapshot` over one raw snapshot, under one scope.
pub struct ScopedSnapshot<S> {
    raw: S,
    scope: MetadataScope,
    ts: u64,
}

/// Opens a [`ScopedSnapshot`] under `scope` from `src`: the checks first, then exactly one raw snapshot.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for a non-`ObjectIo` scope, `MD_SNAPSHOT_TOO_OLD` for `at = Some(0)` and `MD_DEADLINE` past
/// the scope's deadline, all before `src` is asked; otherwise `src`'s failure class.
pub(crate) async fn open<Src: SnapshotSource>(
    src: &Src,
    scope: &MetadataScope,
    at: Option<u64>,
) -> Result<ScopedSnapshot<Src::Raw>, MdError> {
    check_snapshot_open(scope, at, Instant::now())?;
    let (ts, raw) = src.raw_snapshot(at).await?;
    Ok(ScopedSnapshot {
        raw,
        scope: scope.clone(),
        ts,
    })
}

impl<S: PolicySnapshot> ReadSnapshot for ScopedSnapshot<S> {
    fn scope(&self) -> &MetadataScope {
        &self.scope
    }

    fn read_ts(&self) -> u64 {
        self.ts
    }

    async fn get<R: SnapshotRecord>(
        &mut self,
        k: &R::Key,
    ) -> Result<Option<Versioned<R>>, MdError> {
        // SEAM-03 INV-MD-62: the key is the typed key under this snapshot's scope, refused before a read otherwise
        let key = snapshot_key::<R>(&self.scope, k)?;
        let Some(bytes) = self.raw.get(key.clone()).await? else {
            return Ok(None);
        };
        // SEAM-03 INV-MD-05: every value passes the §3.5 owner check against its key before any field is used
        let v = decode_record::<R>(&key, &bytes)?;
        // SEAM-03 INV-MD-38: R9, a body that names its own key is read only under that key
        if let Some(own) = v.record.self_key()?
            && own.encode(&self.scope)? != key
        {
            return Err(NvStxError::builder(md::MD_VALUE_MALFORMED).build());
        }
        Ok(Some(v))
    }
}

#[cfg(test)]
#[path = "read_snapshot_tests.rs"]
mod tests;
