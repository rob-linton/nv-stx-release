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
//! The scope and `at` checks run before the store is asked (`snapshot_scope`): a scope that is neither `ObjectIo` nor
//! (S4.3 PR-C C1) the read-only `RetireCensus` is `MD_SCOPE_VIOLATION`, an expired deadline `MD_DEADLINE`, an `at` past its hold bound `MD_SNAPSHOT_TOO_OLD`. `at` is
//! an opaque `ReadTs` that only another snapshot's `read_ts()` mints, so it is never a number from client data. The
//! snapshot keeps the scope `snapshot_scope` returns, whose deadline is the hold bound (at most `MAX_SNAPSHOT_HOLD`,
//! below the GC `min_mvcc_history`), and `snapshot_key` rechecks it on every `get`: past it, `MD_DEADLINE` with no
//! store read. The SafePoint check itself lands with the GC coordinator (OD-MD-35); what TiKV answers for a timestamp
//! below its GC safe point is qualify in M0 (`tikv-pd-fit`).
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
use std::sync::Arc;
use std::time::Instant;

use core::num::NonZeroU64;
use nv_stx_errors::{NvStxError, md};

use nv_stx_metadata::authority::{
    CensusCursor, CensusPage, CensusPart, MdError, MetadataScope, ReadSnapshot, ReadTs, RecordKey,
    ScanKey, ScanRows, ScopePurpose, ScopedRange, SnapshotRecord, StagingLeasePage, Versioned,
    directory_census_page, directory_census_range, snapshot_key, snapshot_range, snapshot_scope,
    staging_lease_page, staging_lease_range,
};
use nv_stx_metadata::records::record_directory::RecordDirectoryEntry;

use crate::authority::decode_record;
use crate::gc_safepoint::BrokerLease;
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

    /// (S4.3 C2) This source's broker lease, whose `check_read_ts` the retirement census's pin check runs; `None` for
    /// a source without one (unit tests and bed tools, as `TikvAuthority::gc_enter`).
    fn gc_lease(&self) -> Option<Arc<BrokerLease>> {
        None
    }
}

/// A §3.7b `ReadSnapshot` over one raw snapshot, under one scope.
pub struct ScopedSnapshot<S> {
    raw: S,
    /// The scope `snapshot_scope` returned: the caller's, with the hold bound as its deadline.
    scope: MetadataScope,
    ts: NonZeroU64,
    /// (S4.3 C2) The opening source's broker lease (`SnapshotSource::gc_lease`), for the census pin check.
    gc: Option<Arc<BrokerLease>>,
}

/// Opens a [`ScopedSnapshot`] under `scope` from `src`: the checks first, then exactly one raw snapshot.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for a scope neither `ObjectIo` nor `RetireCensus`, `MD_DEADLINE` past the scope's deadline and
/// `MD_SNAPSHOT_TOO_OLD` for an `at` past its hold bound, all before `src` is asked; `MD_AUTHORITY_UNAVAILABLE` if the
/// store answers a timestamp of 0 (never a TSO); otherwise `src`'s failure class.
pub(crate) async fn open<Src: SnapshotSource>(
    src: &Src,
    scope: &MetadataScope,
    at: Option<ReadTs>,
) -> Result<ScopedSnapshot<Src::Raw>, MdError> {
    // SEAM-03 INV-MD-62: purpose, deadline and the pinned timestamp's hold bound before the store is asked
    let kept = snapshot_scope(scope, at, Instant::now())?;
    let (ts, raw) = src.raw_snapshot(at.map(|t| t.store_version())).await?;
    let ts = NonZeroU64::new(ts)
        .ok_or_else(|| NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build())?;
    Ok(ScopedSnapshot {
        raw,
        scope: kept,
        ts,
        gc: src.gc_lease(),
    })
}

/// A [`ScopedSnapshot`] under `scope` over a raw snapshot CP-019 itself opened at `ts` (taken at `opened`) for an
/// earlier read of the same request: storage's exec view (`exec_reads::HeldSnapshot`). No store call is made.
///
/// # Errors
/// As [`open`] with `at = None`: `MD_SCOPE_VIOLATION` for a non-`ObjectIo` scope, `MD_DEADLINE` past the scope's
/// deadline (now); `MD_AUTHORITY_UNAVAILABLE` for a timestamp of 0.
pub(crate) fn scoped_from_open<S: PolicySnapshot>(
    raw: S,
    ts: u64,
    opened: Instant,
    scope: &MetadataScope,
) -> Result<ScopedSnapshot<S>, MdError> {
    // SEAM-03 INV-MD-62: the scope's deadline is checked now; the hold bound counts from the raw snapshot's own open,
    // never from this call, so holding it across the view does not extend MAX_SNAPSHOT_HOLD
    if scope.deadline().expired(Instant::now()) {
        return Err(NvStxError::builder(md::MD_DEADLINE).build());
    }
    let kept = snapshot_scope(scope, None, opened)?;
    let ts = NonZeroU64::new(ts)
        .ok_or_else(|| NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build())?;
    Ok(ScopedSnapshot {
        raw,
        scope: kept,
        ts,
        // an exec view (ObjectIo) runs no census; its pin check would still read the SafePoint in the snapshot
        gc: None,
    })
}

impl<S: PolicySnapshot> ReadSnapshot for ScopedSnapshot<S> {
    fn scope(&self) -> &MetadataScope {
        &self.scope
    }

    fn snapshot_version(&self) -> NonZeroU64 {
        self.ts
    }

    async fn get<R: SnapshotRecord>(
        &mut self,
        k: &R::Key,
    ) -> Result<Option<Versioned<R>>, MdError> {
        // SEAM-03 INV-MD-62: the deadline is rechecked and the key is the typed key under this snapshot's scope, both
        // before a read
        let key = snapshot_key::<R>(&self.scope, k, Instant::now())?;
        // SEAM-03 INV-MD-05: every value passes the §3.5 owner check against its key before any field is used (a
        // leased entry ran it on its first decode of these exact bytes, R2b)
        let Some(v) = self.raw.get_decoded::<R>(key.clone()).await? else {
            return Ok(None);
        };
        self.verified(&key, v).map(Some)
    }

    async fn get_many<R: SnapshotRecord>(
        &mut self,
        ks: &[R::Key],
    ) -> Result<Vec<Option<Versioned<R>>>, MdError> {
        // SEAM-03 INV-MD-62: every key is built and its deadline checked exactly as `get` does, all before the read
        let now = Instant::now();
        let keys = ks
            .iter()
            .map(|k| snapshot_key::<R>(&self.scope, k, now))
            .collect::<Result<Vec<_>, _>>()?;
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        // D36: one batch read (sized by the family's largest value) in place of one round trip per key
        let values = self.raw.get_many(keys.clone(), value_max::<R>()).await?;
        // SEAM-03 INV-MD-19: one answer per key, never a short list read as absences
        if values.len() != keys.len() {
            return Err(NvStxError::builder(nv_stx_errors::err::ERR_INTERNAL).build());
        }
        keys.iter()
            .zip(values)
            .map(|(key, v)| match v {
                None => Ok(None),
                // SEAM-03 INV-MD-05: every value passes the §3.5 owner check against its key before any field is used
                Some(bytes) => self
                    .verified(key, decode_record::<R>(key, &bytes)?)
                    .map(Some),
            })
            .collect()
    }

    async fn scan<R: SnapshotRecord>(
        &mut self,
        r: &ScopedRange<R>,
        limit: u32,
    ) -> Result<ScanRows<R>, MdError>
    where
        R::Key: ScanKey,
    {
        // SEAM-03 INV-MD-62: the deadline, the limit and both bounds under this snapshot's scope, before a read
        let range = snapshot_range::<R>(&self.scope, r, limit, Instant::now())?;
        let pairs = self.raw.scan(range.start, range.end, limit).await?;
        // SEAM-03 INV-MD-19: never more rows than asked; a store that answers more is a fault, not a page
        if pairs.len() > usize::try_from(limit).unwrap_or(usize::MAX) {
            return Err(NvStxError::builder(nv_stx_errors::err::ERR_INTERNAL).build());
        }
        pairs
            .into_iter()
            .map(|(k, v)| {
                // SEAM-03 INV-MD-05: every row passes the §3.5 owner check and R9 against its key before release
                let row = self.verified(&k, decode_record::<R>(&k, &v)?)?;
                Ok((R::Key::decode_under(&self.scope, &k)?, row))
            })
            .collect()
    }

    async fn scan_directory_census(
        &mut self,
        part: CensusPart,
        after: Option<CensusCursor>,
        limit: u32,
    ) -> Result<CensusPage, MdError> {
        // SEAM-03 INV-MD-62: (R-S43C1) the deadline, the purpose, the limit and both bounds (the cursor re-checked inside
        // this snapshot's own range) before a read
        let range =
            directory_census_range(&self.scope, part, after.as_ref(), limit, Instant::now())?;
        let pairs = self.raw.scan(range.start, range.end, limit).await?;
        // SEAM-03 INV-MD-05: every returned row passes the §3.5 owner check and R9 against its key; one failure fails
        // the page (a row stamped for another namespace is MD_OWNERSHIP_MISMATCH, never skipped)
        directory_census_page(&self.scope, part, pairs, limit, |k, v| {
            self.verified(k, decode_record::<RecordDirectoryEntry>(k, v)?)
        })
    }

    async fn scan_staging_leases(
        &mut self,
        after: Option<CensusCursor>,
        limit: u32,
    ) -> Result<StagingLeasePage, MdError> {
        // SEAM-03 INV-MD-62: (R-S43C1) as `scan_directory_census`, over `ns ‖ 0x24 ‖ *`
        let range = staging_lease_range(&self.scope, after.as_ref(), limit, Instant::now())?;
        let pairs = self.raw.scan(range.start, range.end, limit).await?;
        // SEAM-03 INV-MD-05: the family has no registered value schema, so only the §3.5 header is decoded, with the
        // owner stamp checked against the key before any field is used
        staging_lease_page(&self.scope, pairs, limit, |k, v| {
            crate::authority::decode_header(k, v)
        })
    }

    async fn census_pin_blocks(&mut self) -> Result<bool, MdError> {
        // SEAM-03 INV-MD-62: the hold bound, before any read
        if self.scope.deadline().expired(Instant::now()) {
            return Err(NvStxError::builder(md::MD_DEADLINE).build());
        }
        // SEAM-03 INV-MD-02: (R-S43C1-d) the pin check exists under the RetireCensus purpose only, for the scope's own
        // namespace (both from the kernel's grant, never from a caller's field)
        if self.scope.purpose() != ScopePurpose::RetireCensus {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        let (Some(tenant), Some(namespace)) = (self.scope.tenant_id(), self.scope.namespace_id())
        else {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        };
        let census_ts = self.ts.get();
        // SEAM-03 OD-MD-35: never a census read at or below the SafePoint this broker last read
        if let Some(gc) = &self.gc {
            gc.check_read_ts(census_ts)?;
        }
        // SEAM-03 INV-MD-07: (R-S43C1-d) the deployment-domain lease rows are read here, inside CP-019, in this same
        // snapshot; the RetireCensus scope's family gate still admits none of them, and only the bool leaves
        crate::gc_safepoint::census_pin_blocks(
            &mut self.raw,
            tenant.as_bytes(),
            namespace.as_bytes(),
            census_ts,
        )
        .await
    }
}

/// The largest stored value of `R`'s family, which sizes [`ScopedSnapshot::get_many`]'s batches: the directory and page
/// bounds where `R` is one of those families, else the largest value any family stores.
fn value_max<R: SnapshotRecord>() -> usize {
    use nv_stx_metadata::authority::Record;
    use nv_stx_metadata::records::record_directory::{ManifestPageBody, RecordDirectoryEntry};
    if R::FAMILY == RecordDirectoryEntry::FAMILY {
        crate::authority::DIRECTORY_VALUE_MAX
    } else if R::FAMILY == ManifestPageBody::FAMILY {
        crate::authority::PAGE_VALUE_MAX
    } else {
        crate::lb_adapter::MIXED_VALUE_MAX
    }
}

impl<S: PolicySnapshot> ScopedSnapshot<S> {
    /// A decoded value of the record at `key` (owner-checked by its decode), through the key checks every snapshot read
    /// makes before a field is used: `get`'s memoised decode and `get_many`'s batch share them.
    fn verified<R: SnapshotRecord>(
        &self,
        key: &[u8],
        v: Versioned<R>,
    ) -> Result<Versioned<R>, MdError> {
        // SEAM-03 INV-MD-38: R9, a body that names its own key is read only under that key
        if !v.record.owns_key(key)?
            || v.record
                .self_key()?
                .is_some_and(|own| own.encode(&self.scope).ok().as_deref() != Some(key))
        {
            return Err(NvStxError::builder(md::MD_VALUE_MALFORMED).build());
        }
        Ok(v)
    }
}

#[cfg(test)]
#[path = "read_snapshot_tests.rs"]
mod tests;
