//! Storage's exec reads (SEAM-03 0.30 §3.16 skeleton item (g); D36 D9 E3, the bed only): the facts nv-stx-storage's
//! `ExecAuthority` answers SEAM-08 `Dispatch` admission from, read in **one** snapshot through the same
//! [`PolicyStateStore`] port and value path `ReadPolicyState` uses. This is not an LB adapter operation: nothing here is
//! reachable from nv-stx-lb, so INV-MD-34's closed set is unchanged.
//!
//! The caller (nv-stx-storage) runs the acceptance rule first: it reads nothing for a namespace the session peer is not
//! authorized for (SEAM-08 §3.8 row 1). Every answer is for the asked scope only:
//! - the namespace: the [`GuardStandIns::namespace_authority`] stand-in (OD-MD-36, the sealed fixture or the bed
//!   source; never a product value) with `policy_generation` from NsPolicy stripe 0 read at the snapshot, the same rule
//!   as `ReadPolicyState` (§3.8 writes all S stripes in one transaction);
//! - the endpoints: the stand-in's `(EndpointId, EndpointGeneration)` rows of that scope (OD-MD-29 item (1));
//! - the bucket: BucketRecord `0x03` by ID under the scope's key, through the §3.5 owner check, answered only when its
//!   `bucket_id` is the asked one and it is `Active` (a `Deleting` bucket keeps its context, so the state is the only
//!   thing that stops a token issued before the delete).

use super::{
    GuardStandIns, PolicySnapshot, PolicyStateStore, malformed, read_record, stripe_generation,
};
use std::time::Instant;

use crate::authority::{TikvAuthority, TikvPolicySnapshot};
use crate::read_snapshot::ScopedSnapshot;
use nv_stx_metadata::authority::{
    BucketRecordKey, MdError, MetadataScope, NamespaceKey, PolicyStripeKey, StripeScope,
};
use nv_stx_metadata::lb_adapter::NamespaceAuthorityView;
use nv_stx_metadata::records::policy_state::{BucketRecord, BucketState};
use nv_stx_types::NamespaceScope;
use nv_stx_types::context::BucketContext;
use nv_stx_types::generation::{EndpointGeneration, PolicyGeneration};
use nv_stx_types::id::{BucketId, EndpointId};

/// What one snapshot says about one scope and one bucket. Every field is for the asked scope only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecFacts {
    /// The namespace's view, or `None` when no stand-in is held for the scope (refused by the caller, never a default).
    pub namespace: Option<NamespaceAuthorityView>,
    /// The asked bucket's context, or `None` when it is absent, not this namespace's or not `Active`.
    pub bucket: Option<BucketContext>,
    /// The scope's endpoints at their current generation.
    pub endpoints: Vec<(EndpointId, EndpointGeneration)>,
}

/// Reads [`ExecFacts`] for `scope` and `bucket` in one snapshot.
///
/// # Errors
/// The store's failure class (the caller refuses the `Dispatch`: authority unavailable, never "not yours");
/// `MD_VALUE_MALFORMED` for an absent NsPolicy stripe 0 of a namespace with a stand-in (a structural key), or a
/// BucketRecord naming another bucket ID; `MD_OWNERSHIP_MISMATCH` for a record whose owner stamp is another
/// namespace's (INV-MD-05).
pub async fn read_exec_facts<S: PolicyStateStore, G: GuardStandIns>(
    store: &S,
    stand_ins: &G,
    scope: &NamespaceScope,
    bucket: Option<BucketId>,
) -> Result<ExecFacts, MdError> {
    let mut snap = store.snapshot().await?;
    facts_in(&mut snap, stand_ins, scope, bucket).await
}

/// The raw snapshot [`read_exec_facts_held`] read the view at, held so that the same request's object reads (the GET
/// engine's resolve, release row, pages and directory entries) read at the same timestamp: one TSO per GET for both.
/// Only [`HeldSnapshot::into_scoped`] reads through it again, under the request's own kernel-minted scope.
pub struct HeldSnapshot {
    raw: TikvPolicySnapshot,
    ts: u64,
    opened: Instant,
}

impl HeldSnapshot {
    /// The §3.7b snapshot of `scope` at the view's timestamp, held no longer than `MAX_SNAPSHOT_HOLD` from the view's
    /// open.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for a non-`ObjectIo` scope, `MD_DEADLINE` past the scope's deadline; no store call.
    pub fn into_scoped(
        self,
        scope: &MetadataScope,
    ) -> Result<ScopedSnapshot<TikvPolicySnapshot>, MdError> {
        crate::read_snapshot::scoped_from_open(self.raw, self.ts, self.opened, scope)
    }
}

impl core::fmt::Debug for HeldSnapshot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HeldSnapshot")
            .field("ts", &self.ts)
            .finish_non_exhaustive()
    }
}

/// [`read_exec_facts`] over `authority`, also returning the snapshot it read at for the request's object reads.
///
/// # Errors
/// As [`read_exec_facts`].
pub async fn read_exec_facts_held<G: GuardStandIns>(
    authority: &TikvAuthority,
    stand_ins: &G,
    scope: &NamespaceScope,
    bucket: Option<BucketId>,
) -> Result<(ExecFacts, HeldSnapshot), MdError> {
    // before the TSO, so the hold bound is never later than the snapshot's real age allows
    let opened = Instant::now();
    let (ts, mut raw) = authority.snapshot_at(None).await?;
    let facts = facts_in(&mut raw, stand_ins, scope, bucket).await?;
    Ok((facts, HeldSnapshot { raw, ts, opened }))
}

async fn facts_in<P: PolicySnapshot, G: GuardStandIns>(
    snap: &mut P,
    stand_ins: &G,
    scope: &NamespaceScope,
    bucket: Option<BucketId>,
) -> Result<ExecFacts, MdError> {
    // SEAM-03 OD-MD-29: the stand-ins answer only for the asked scope (the sealed fixture or the bed source)
    let stand_in = stand_ins.namespace_authority(scope);
    let namespace = match stand_in {
        None => None,
        Some(s) => {
            // SEAM-03 INV-MD-16 OD-MD-36: NsPolicy stripe 0, read once in this snapshot, as ReadPolicyState reads it;
            // a structural key, so absent is malformed state
            let stripe0 = stripe_generation(
                &mut *snap,
                scope,
                PolicyStripeKey {
                    scope: StripeScope::Namespace,
                    stripe: 0,
                },
            )
            .await?
            .ok_or_else(malformed)?;
            let view = s.view(PolicyGeneration::new(stripe0.get()).ok_or_else(malformed)?);
            // SEAM-03 INV-MD-34 OD-MD-36: the same answer rule as ReadPolicyState, so a confidential stand-in is
            // refused here as it is there, never answered
            view.check_shape().map_err(|_| malformed())?;
            Some(view)
        }
    };
    let bucket = match bucket {
        None => None,
        Some(id) => read_active_bucket(snap, scope, id).await?,
    };
    Ok(ExecFacts {
        namespace,
        bucket,
        endpoints: stand_ins.endpoints_of(scope),
    })
}

async fn read_active_bucket<P: PolicySnapshot>(
    snap: &mut P,
    scope: &NamespaceScope,
    id: BucketId,
) -> Result<Option<BucketContext>, MdError> {
    // SEAM-03 INV-MD-05: the key is under this scope's header, so another namespace's bucket is simply absent; a value
    // stamped with another owner is refused by the §3.5 check in read_record
    let key = BucketRecordKey { bucket: id }.encode_in(scope)?;
    let Some(record) = read_record::<BucketRecord, _>(snap, key).await? else {
        return Ok(None);
    };
    // SEAM-03 INV-MD-05: validated before release: the record under a bucket's key names that bucket; anything else
    // is malformed state
    if record.bucket_id.as_slice() != id.as_bytes().as_slice() {
        return Err(malformed());
    }
    // D9 E3, item (g) (the §3.20 lifecycle): only an Active bucket is answered; a Deleting or Tombstoned one is "not a
    // bucket here"
    if record.state != BucketState::Active as i32 {
        return Ok(None);
    }
    Ok(Some(record.bucket_context()?))
}
