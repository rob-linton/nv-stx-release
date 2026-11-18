//! S4.20 slice 1: storage's half of C2 `AppendMeterCheckpoint` (SEAM-03 §3.16; SEAM-25 INV-BIL-30), in every build that
//! links CP-019 (S4.21 5a: the product META host wires it too). CP-019's adapter accepts the request and hands over a
//! `MeterAppend`; this log mints
//! the transaction's IDs with the storage kernel (SEAM-02: CommitId 0x0013, one OutboxEventId 0x0022 per part, as
//! `scc_metadata` mints its own) and runs the append against the build's metadata authority. It never builds a scope,
//! names a namespace or chooses a producer: those are the adapter's, behind its sealed door. No body is logged.
// SEAM-03 INV-MD-61 OD-MD-29: the broker's meter intake, storage's half; the bed's acceptance facts are stand-in rows
// (C4: never T1-100 evidence), the product's the assignment records (S4.21 5a)

use std::sync::Arc;

use nv_stx_cp_019_tikv_metadata::lb_adapter::{MeterAppend, MeterFuture, MeterLog};
use nv_stx_errors::{NvStxError, err};
use nv_stx_kernel::ids;
use nv_stx_metadata::authority::MetadataAuthority;
use nv_stx_types::id::{CommitKind, OutboxEventId, OutboxEventKind};

/// The meter log over one metadata authority (the bed's shared `TikvAuthority`, or a test's in-memory one).
pub(crate) struct StorageMeterLog<A> {
    authority: Arc<A>,
}

impl<A> StorageMeterLog<A> {
    pub(crate) fn new(authority: Arc<A>) -> Self {
        Self { authority }
    }
}

impl<A> MeterLog for StorageMeterLog<A>
where
    A: MetadataAuthority + Send + Sync + 'static,
{
    fn append(&self, append: MeterAppend) -> MeterFuture<'_> {
        Box::pin(async move {
            // SEAM-02 INV-DM-24: the storage kernel mints every ID of the transaction, from the OS CSPRNG, before the
            // first await (the entropy source is not held across it)
            let ids = {
                let mut entropy = crate::exec::entropy::OsEntropy::new();
                let commit = ids::mint::<ids::Storage, CommitKind>(&mut entropy);
                let events = (0..append.parts())
                    .map(|_| ids::mint::<ids::Storage, OutboxEventKind>(&mut entropy))
                    .collect::<Result<Vec<OutboxEventId>, _>>();
                commit.and_then(|c| events.map(|e| (c, e)))
            };
            let Ok((commit, events)) = ids else {
                tracing::error!("md.lb_adapter: meter append drew no CommitId or OutboxEventId");
                return Err(NvStxError::builder(err::ERR_INTERNAL).build());
            };
            // an Unqualified timestamp: advisory on the events and the dedup record, never a SEAM-06 decision
            let now_unix_ms = crate::exec::audit_s1::wall_ns()
                .div_euclid(1_000_000)
                .max(1);
            append
                .run(&*self.authority, commit, &events, now_unix_ms)
                .await
        })
    }
}
