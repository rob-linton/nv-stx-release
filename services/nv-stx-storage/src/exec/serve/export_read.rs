//! (S4.18 T5-1b) A namespace export's pool payload read through this server's GET engine (the recovery export methods,
//! `crate::recovery_methods::export`): one whole-object GET of one version, by its generation
//! ([`VersionSelector::Generation`], never the latest, SEAM-14 owner condition C4), in the snapshot held at the export's
//! own `T` (`HeldSnapshot::at_export`), under the export-read context the export product minted for that object. The
//! engine's own admission, visibility, record CRC-32C and whole-object digest checks apply ([`WholeDigest::Verify`]); the
//! kernel READ scopes are the ones every GET takes ([`DataPath::read_scopes`]), under a capability ID the storage kernel
//! draws for this read, and a fresh execution generation of this worker. Modelled on `repository_read`.

use std::sync::Arc;

use nv_stx_errors::{ErrorCode, err};
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_object_io::pipeline::engine::{GetRequest, ReadRange, VersionSelector};
use nv_stx_object_io::pipeline::get::{GetError, HeldRead, WholeDigest};
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{BucketId, InternalGenerationId, ScopedCapabilityKind};
use nv_stx_types::name::ObjectKey;

use super::DataPath;
use crate::exec::Executions;
use crate::exec::entropy::OsEntropy;

fn get_code(e: GetError) -> ErrorCode {
    match e {
        GetError::NotLocal => err::ERR_NOT_AVAILABLE,
        e => e.into_error().code(),
    }
}

impl DataPath {
    /// The decoded payload of version `generation` of `key` in `bucket`, read at the held export snapshot `held` under
    /// `ctx` (module docs), at most `max` bytes: a longer version is refused from its head, before any body byte.
    ///
    /// # Errors
    /// The engine's refusal code (`ERR_NOT_AVAILABLE` for a record on another node or a namespace with no allocation
    /// here); `ERR_LIMIT_EXCEEDED` over `max`; `ERR_INTERNAL` for a GET that ends short of its length.
    #[allow(
        clippy::too_many_arguments,
        reason = "one GET's own fields: its context, object, version, worker generation, snapshot and bound"
    )]
    pub(crate) async fn export_payload<H: HeldRead>(
        &self,
        ctx: Arc<RequestContext>,
        bucket: BucketId,
        key: ObjectKey,
        generation: InternalGenerationId,
        executions: &Executions,
        held: H,
        max: u64,
    ) -> Result<Vec<u8>, ErrorCode> {
        let exec = executions.draw().ok_or(err::ERR_INTERNAL)?;
        let cap = ids::mint::<Storage, ScopedCapabilityKind>(&mut OsEntropy::new())
            .map_err(|_| err::ERR_INTERNAL)?;
        let Some(scopes) = self.read_scopes(&ctx, *cap.as_bytes()) else {
            tracing::warn!("export read: no allocation for the namespace on an open pool");
            return Err(err::ERR_NOT_AVAILABLE);
        };
        let req = GetRequest {
            bucket,
            key,
            // (nv-stx7's SEAM-14 condition C4) the version the export's page named at T, never the latest
            version: VersionSelector::Generation(generation),
            range: ReadRange::Whole,
        };
        // SEAM-05 INV-IO-28: the engine's own visibility and digest checks; an unreleased version is its refusal
        let mut session = self
            .engine
            .get_held(ctx, &req, scopes, exec, WholeDigest::Verify, held)
            .await
            .map_err(get_code)?;
        let len = session.meta().logical_length;
        // over the bound is refused from the head, before any body byte (never truncated)
        if len > max {
            return Err(err::ERR_LIMIT_EXCEEDED);
        }
        let mut out = Vec::with_capacity(usize::try_from(len).unwrap_or(0));
        while let Some(lease) = session.next().await {
            let lease = lease.map_err(get_code)?;
            if u64::try_from(out.len().saturating_add(lease.view().len())).unwrap_or(u64::MAX) > len
            {
                tracing::error!(want = len, "export read: the GET answered past its length");
                return Err(err::ERR_INTERNAL);
            }
            out.extend_from_slice(lease.view());
        }
        if u64::try_from(out.len()).ok() != Some(len) {
            tracing::error!(
                want = len,
                got = out.len(),
                "export read: the GET ended short of its length"
            );
            return Err(err::ERR_INTERNAL);
        }
        Ok(out)
    }
}
