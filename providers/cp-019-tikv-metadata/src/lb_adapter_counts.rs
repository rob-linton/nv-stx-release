//! S4.2 C1 (WP-D3-02 task 8; SEAM-03 §3.7 `count_bucket_versions`, OD-MD-26 (a)): one bucket's whole version counts,
//! served over the broker protocol (OD-MD-09, `nv_stx_metadata::broker::BrokerOp::CountVersions`) to nv-stx-agent's
//! management host, the first caller of `count_bucket_versions`.
//!
//! The order; every step before the count refuses without registering anything:
//! 1. the peer role and decode (the search's, in `serve_broker`);
//! 2. the namespace authority view held for the selected namespace;
//! 3. one snapshot: the search's own admission (NsPolicy stripe 0, the principal's `Active` membership homed in the
//!    tenant, the bucket by ID, then `s3:ListBucketVersions` on it from the namespace's evaluator);
//! 4. the count, through the store's `count_versions_now` port: a namespace `SnapshotInventory` lease registered at
//!    one fresh timestamp, the bucket's group range read under it, the lease released.
//!
//! The broker derives the metering authority from that admission (SEAM-03 §3.7 [ARCH] "scope derived by the broker"):
//! no request names a purpose, and no `MeteringReconcile` scope is minted outside CP-019. The count is of the bucket
//! the admission resolved, never the request's bytes. Every failure of step 2 or 3 is the search's one concealed
//! `ERR_CONCEALED_NOT_FOUND`, so the count never tells whether a namespace or a bucket exists (SEAM-14 INV-AUZ-18).
//! The answer holds counts only: no key, version ID, generation or resume position.

use std::time::{Duration, Instant};

use nv_stx_auth::s3cred::Clock;
use nv_stx_errors::{Deadline, NvStxError, md};
use nv_stx_metadata::broker::{BrokerRequest, CountVersions, VersionCounts};

use super::search::{BucketSel, concealed};
use super::{
    EndpointDirectory, GuardStandIns, HolderDirectory, LbAdapter, PolicyStateStore,
    ServiceAssignments,
};
use crate::token_seal::TokenRootRing;

/// The broker's own bound on one count: the scan and the lease's register and release, checked before every read. It
/// is below storage's 8 s host bound on a count (itself below the agent's 9 s wait and its 10 s request deadline), so a
/// slow count ends here with `MD_DEADLINE` and releases its lease, rather than being dropped by the host with its lease
/// row left to expire. The lease outlives it (`COUNT_LEASE_TTL`), so a count never reads below the safe point.
const COUNT_CALL_BUDGET: Duration = Duration::from_secs(6);

impl<E, S, P, G, O, K, R, H> LbAdapter<E, S, P, G, O, K, R, H>
where
    E: EndpointDirectory,
    S: ServiceAssignments,
    P: PolicyStateStore,
    G: GuardStandIns,
    K: Clock,
    R: TokenRootRing,
    H: HolderDirectory,
{
    /// The version counts of `c.bucket` for `req`'s principal in its selected namespace (module docs).
    pub(super) async fn count_versions(
        &self,
        req: &BrokerRequest,
        c: &CountVersions,
    ) -> Result<VersionCounts, NvStxError> {
        let deadline = Deadline::after(Instant::now(), COUNT_CALL_BUDGET);
        let scope = req.scope;
        // SEAM-03 INV-MD-02 OD-MD-36: no view held for the selected namespace answers as no namespace (concealed)
        let Some(authority) = self.ports.guards.namespace_authority(&scope) else {
            return Err(concealed());
        };
        let admitted = {
            let mut snap = self.ports.store.snapshot().await?;
            // SEAM-03 INV-MD-29: the search's own admission, so a denied, foreign and absent bucket answer alike
            self.admit(
                &mut snap,
                &scope,
                &req.principal,
                BucketSel::Id(c.bucket),
                &authority,
                "s3:ListBucketVersions",
            )
            .await
            .inspect_err(|e| {
                if e.code() == md::MD_VALUE_MALFORMED || e.code() == md::MD_OWNERSHIP_MISMATCH {
                    // an integrity failure names the code only: never a principal or a bucket
                    tracing::error!(code = ?e.code(), "md.broker: version count refused on malformed stored state");
                }
            })?
        };
        // SEAM-03 INV-MD-07: the count reads the admitted namespace and bucket only, never the request's bytes
        let n = self
            .ports
            .store
            .count_versions_now(&scope, admitted.bucket, deadline)
            .await?;
        if n.bucket_id != admitted.bucket {
            return Err(NvStxError::builder(nv_stx_errors::err::ERR_INTERNAL).build());
        }
        Ok(VersionCounts {
            bucket: n.bucket_id,
            snapshot_ts: n.snapshot_ts,
            versions: n.versions,
            delete_markers: n.delete_markers,
        })
    }
}
