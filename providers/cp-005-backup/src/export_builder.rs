//! S4.18 T5-1: CP-005's namespace export builder, its answer to the kernel's `Export` `DISPATCH`
//! ([`EXPORT`], SEAM-24 §3.6 `nv-stx.recovery.v1`, §3.16) on the `nvpv` session with nv-stx-storage. (S4.18 T4-3d d2)
//! The kernel's `StageRestore` goes to the restore stager ([`crate::stager`]); every other method goes to the checkpoint
//! builder's session ([`crate::builder::RecoverySession`]) unchanged.
//!
//! Inside the open `DISPATCH`, through the session's [`Requester`] (host methods nested in it, each with a bounded
//! wait), in this order:
//! 1. `BeginExport` ([`BEGIN_EXPORT`]) for the export the dispatch names: the host answers the kernel's
//!    [`ExportTicket`] (the source scope, the source checkpoint as provenance, the live snapshot, the profile, the
//!    storage node and (S4.18 T5-1b) the package object bound `object_max`, whose effective value
//!    ([`export::effective_object_max`]) every put is held to). The kernel opened the export; CP-005 never chooses its namespace or snapshot.
//! 2. `ExportRead` ([`EXPORT_READ`]) from the empty cursor until `done`: pages of decoded logical objects. Each object,
//!    as it comes, is stored as an `NXBK` kind-11 container at `obj/<n:016x>.xo` (`PutExportObject`,
//!    [`PUT_EXPORT_OBJECT`]); only its bucket name, stored size and digest are kept, never the payload. (S4.18 T5-1b)
//!    Each page's `skipped_delete_markers` (current delete markers the kernel omitted) is summed. (S4.18 T5-1b, T5-1d
//!    folded) An object over the bound arrives as the kernel cut it, part 0 and frames-only parts, possibly over
//!    several pages: each part is its own container (`n` counts containers) and manifest entry (`part`/`parts`), and
//!    the parts are checked as a chain ([`PartChain`]) before their put.
//! 3. The kind-10 header ([`export::HEADER_PATH`]): the scope's bucket names (sorted, deduplicated), current versions,
//!    logical content, explicit `none` export encryption, and the writer (this release, the ticket's node).
//! 4. The kind-12 manifest body over the header and the objects, carrying the summed `skipped_delete_markers` (field
//!    11, which the kernel checks against its own sum at the manifest's put); `SignExportManifest`
//!    ([`SIGN_EXPORT_MANIFEST`]) of it:
//!    storage's service leaf answers the trailer over the export domain tag (CP-005 never signs and holds no key), and
//!    the signed container is put last ([`export::MANIFEST_PATH`]): the kernel finalizes the export on that put.
//! 5. The answer is the [`ExportReport`] (the manifest digest, the object count, the payload bytes; objects, never
//!    containers).
//!
//! Any refusal (the host's, or the builder's own) answers the refusal's code; nothing is put after a failed step, so a
//! package without its manifest is never complete. That includes the kernel's `ERR_LIMIT_EXCEEDED` (an object over the
//! export object limit, refused at `BeginExport` before any object is put, or on a page) and a fenced snapshot.
//!
//! Scope (S4.18 T5-1b): the kernel reads unencrypted namespaces, inline or pool payloads of up to 4 MiB
//! (`export::OBJECT_PAYLOAD_MAX`), current versions only; a stored container over the object bound is refused
//! (`ERR_LIMIT_EXCEEDED`) before its put, never truncated.

use std::collections::BTreeSet;
use std::time::Duration;

use nv_stx_backup::container::{SIG_ALG_ECDSA_P256_SHA256, SignedTrailer};
use nv_stx_backup::export::{
    self, CONTENT_MODE_LOGICAL, EXPORT_ENCRYPTION_NONE, ExportHeader, ExportObject,
    ExportProvenance, ExportScope, ExportWriter, PackageEntry, PackageScope, PartChain,
    VERSIONS_CURRENT,
};
use nv_stx_backup::recovery_family::{
    BEGIN_EXPORT, EXPORT, EXPORT_READ, PUT_EXPORT_OBJECT, SIGN_EXPORT_MANIFEST,
};
use nv_stx_backup::wire::{
    BeginExportRequest, ExportPage, ExportPut, ExportReadRequest, ExportReport, ExportRequest,
    ExportTicket, PutExportObjectRequest, SignExportManifestRequest, SignManifestAnswer,
};
use nv_stx_provider_sdk::nvpv::{self, HandlerResult, Reply, RequestError, Requester};
use nv_stx_types::id::{ExportId, NamespaceId, TenantId};
use prost::Message as _;

use crate::builder::{RecoveryCalls, RecoverySession};

/// How long one host method waits for its `RESPONSE` (the SDK also bounds it by the `DISPATCH`'s remaining budget).
const NESTED_WAIT: Duration = Duration::from_secs(30);

/// The most objects one `ExportRead` asks for.
pub const READ_LIMIT: u32 = 256;

const MALFORMED: &str = "ERR_MALFORMED_MESSAGE";
const LIMIT: &str = "ERR_LIMIT_EXCEEDED";
const INTERNAL: &str = "ERR_INTERNAL";
const UNAVAILABLE: &str = "ERR_DEPENDENCY_UNAVAILABLE";
const DEADLINE: &str = "ERR_DEADLINE_EXCEEDED";

/// A host refusal's registered code; a status the registry does not know is `ERR_INTERNAL`.
fn registered(status: &str) -> &'static str {
    nv_stx_errors::registry::lookup_name(status).map_or(INTERNAL, |e| e.name())
}

/// The code of a request that got no `RESPONSE`.
fn transport(e: &RequestError) -> &'static str {
    match e {
        RequestError::TooLarge => LIMIT,
        RequestError::Timeout => DEADLINE,
        RequestError::NoSession
        | RequestError::UnknownFamily
        | RequestError::SessionEnded
        | RequestError::Io(_) => UNAVAILABLE,
    }
}

/// One host method answered `""`: its body; a refusal or no answer is the code.
pub(crate) fn call_ok(
    host: &dyn RecoveryCalls,
    method: u16,
    body: &[u8],
) -> Result<Vec<u8>, &'static str> {
    match host.call(method, body) {
        Ok(r) if r.status.is_empty() => Ok(r.body),
        Ok(r) => Err(registered(&r.status)),
        Err(e) => Err(transport(&e)),
    }
}

pub(crate) fn id16(b: &[u8]) -> Result<[u8; 16], &'static str> {
    <[u8; 16]>::try_from(b).map_err(|_| MALFORMED)
}

/// The package scope the kernel's ticket names, checked against the export the dispatch named.
fn scope_of(t: &ExportTicket, export: &[u8; 16]) -> Result<PackageScope, &'static str> {
    // SEAM-24 INV-BAK-27: the ticket names exactly one tenant, namespace and export, the one dispatched
    if id16(&t.export_id)? != *export {
        return Err(MALFORMED);
    }
    Ok(PackageScope {
        tenant: TenantId::from_bytes(id16(&t.tenant)?).map_err(|_| MALFORMED)?,
        namespace: NamespaceId::from_bytes(id16(&t.namespace)?).map_err(|_| MALFORMED)?,
        export_id: ExportId::from_bytes(*export).map_err(|_| MALFORMED)?,
        seq: t.seq,
    })
}

/// `PutExportObject` of `bytes` at `path`: its stored size and digest, checked against the host's answer.
fn put(
    host: &dyn RecoveryCalls,
    export: &[u8; 16],
    path: String,
    bytes: Vec<u8>,
    bound: usize,
) -> Result<(u64, [u8; 32]), &'static str> {
    // never truncated: an object over the bound is refused before the request
    if bytes.len() > bound {
        return Err(LIMIT);
    }
    let sha = export::sha256(&bytes);
    let size = u64::try_from(bytes.len()).map_err(|_| LIMIT)?;
    let req = PutExportObjectRequest {
        export_id: export.to_vec(),
        path,
        bytes,
        sha256: sha.to_vec(),
    };
    let answer = call_ok(host, PUT_EXPORT_OBJECT, &req.encode_to_vec())?;
    let a = ExportPut::decode(answer.as_slice()).map_err(|_| MALFORMED)?;
    // the answer is for the object just put
    if a.path != req.path || a.size != size || a.sha256.as_slice() != sha.as_slice() {
        return Err(MALFORMED);
    }
    Ok((size, sha))
}

/// `SignExportManifest` of `body`: the trailer storage's service leaf made over the export domain tag.
fn sign(
    host: &dyn RecoveryCalls,
    export: &[u8; 16],
    body: &[u8],
) -> Result<SignedTrailer, &'static str> {
    let req = SignExportManifestRequest {
        export_id: export.to_vec(),
        manifest_body: body.to_vec(),
    };
    let answer = call_ok(host, SIGN_EXPORT_MANIFEST, &req.encode_to_vec())?;
    let a = SignManifestAnswer::decode(answer.as_slice()).map_err(|_| MALFORMED)?;
    // SEAM-24 INV-BAK-09: only the one algorithm a verifier knows, a 32-byte signer digest and a signature
    let alg = u16::try_from(a.alg).map_err(|_| MALFORMED)?;
    let signer_spki_sha256 =
        <[u8; 32]>::try_from(a.signer_spki_sha256.as_slice()).map_err(|_| MALFORMED)?;
    if alg != SIG_ALG_ECDSA_P256_SHA256 || a.signature.is_empty() {
        return Err(MALFORMED);
    }
    Ok(SignedTrailer {
        alg,
        signer_spki_sha256,
        signature: a.signature,
    })
}

/// The kernel's `Export` (module docs).
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` for a body or a host answer that does not decode or names another export; the host's own
/// refusal code; `ERR_LIMIT_EXCEEDED` for an object over the ticket's bound; a request with no answer
/// (`ERR_DEADLINE_EXCEEDED`, `ERR_DEPENDENCY_UNAVAILABLE`).
pub fn build(body: &[u8], release: [u8; 32], host: &dyn RecoveryCalls) -> HandlerResult {
    let req = ExportRequest::decode(body).map_err(|_| MALFORMED)?;
    let export = id16(&req.export_id)?;
    if export == [0; 16] {
        return Err(MALFORMED);
    }
    let begin = BeginExportRequest {
        export_id: export.to_vec(),
    };
    // SEAM-24 INV-BAK-20: the kernel's ticket names the scope and the snapshot; CP-005 only names the export
    let ticket = call_ok(host, BEGIN_EXPORT, &begin.encode_to_vec())?;
    let t = ExportTicket::decode(ticket.as_slice()).map_err(|_| MALFORMED)?;
    let scope = scope_of(&t, &export)?;
    if t.node.len() != 16 || t.profile_id.len() != 16 || t.checkpoint_id.len() != 16 {
        return Err(MALFORMED);
    }
    // SEAM-24 INV-BAK-20: (S4.18 T5-1b, the owner's ruling (b)) the one effective bound the kernel's ticket names (its
    // object_max, snapshotted at BeginExport; the fallback for a host before T5-1b), never a bound of CP-005's own
    let bound = export::effective_object_max(t.object_max);
    // (S4.18 T5-1b, T5-1d folded) every container the host's pages carry, in order: whole objects or the parts of one
    // (the kernel cuts them; an answer may stop inside an object), each its own `obj/<n>` put and manifest entry
    let mut containers: Vec<PackageEntry> = Vec::new();
    let mut chain = PartChain::new();
    let mut skipped_delete_markers = 0u64;
    let mut cursor = Vec::new();
    loop {
        let read = ExportReadRequest {
            export_id: export.to_vec(),
            cursor: cursor.clone(),
            limit: READ_LIMIT,
        };
        let page = call_ok(host, EXPORT_READ, &read.encode_to_vec())?;
        let page = ExportPage::decode(page.as_slice()).map_err(|_| MALFORMED)?;
        // SEAM-24 INV-BAK-20: (the owner's ruling Q2) omitted delete markers are counted in the manifest, never exported
        skipped_delete_markers = skipped_delete_markers
            .checked_add(page.skipped_delete_markers)
            .ok_or(LIMIT)?;
        for o in page.objects {
            containers.push(put_object(
                host,
                &scope,
                &export,
                &o,
                containers.len(),
                bound,
                &mut chain,
            )?);
        }
        if page.done {
            break;
        }
        // a page that is not the last must move the cursor, or the read never ends
        if page.next_cursor.is_empty() || page.next_cursor == cursor {
            return Err(MALFORMED);
        }
        cursor = page.next_cursor;
    }
    // SEAM-24 INV-BAK-20: (the owner's ruling (c)) the manifest counts objects and their payload bytes, never containers;
    // the last object's parts all arrived
    let (count, payload_bytes) = chain.finish().map_err(|e| {
        tracing::warn!(
            provider = "cp-005",
            reason = e.reason(),
            "export: the host's pages end inside an object"
        );
        MALFORMED
    })?;
    let buckets: BTreeSet<String> = containers.iter().map(|e| e.bucket_name.clone()).collect();
    let header = ExportHeader {
        export_id: export.to_vec(),
        tenant: t.tenant.clone(),
        namespace: t.namespace.clone(),
        profile_id: t.profile_id.clone(),
        profile_version: t.profile_version,
        trust_class: t.trust_class,
        provenance: Some(ExportProvenance {
            checkpoint_id: t.checkpoint_id.clone(),
            seq: t.seq,
            barrier_ts: t.barrier_ts,
            snapshot_ts: t.snapshot_ts,
        }),
        scope: Some(ExportScope {
            buckets: buckets.into_iter().collect(),
            versions: VERSIONS_CURRENT,
        }),
        content_mode: CONTENT_MODE_LOGICAL,
        // SEAM-24 INV-BAK-08: OD-BAK-15 (a) explicit none, written, never implied
        export_encryption: EXPORT_ENCRYPTION_NONE,
        writer: Some(ExportWriter {
            provider_release: release.to_vec(),
            node: t.node.clone(),
        }),
    };
    let header_bytes = export::encode_header(&scope, &header).map_err(|e| {
        tracing::warn!(
            provider = "cp-005",
            reason = e.reason(),
            "export: the ticket gives no valid header"
        );
        MALFORMED
    })?;
    put(
        host,
        &export,
        export::HEADER_PATH.to_owned(),
        header_bytes.clone(),
        bound,
    )?;
    let mut manifest = export::manifest_body_of(&scope, &header_bytes, &containers, payload_bytes)
        .map_err(|_| INTERNAL)?;
    manifest.skipped_delete_markers = skipped_delete_markers;
    let manifest = manifest.encode_to_vec();
    let trailer = sign(host, &export, &manifest)?;
    let digest = export::sha256(&manifest);
    let container = export::encode_manifest(&scope, manifest, trailer).map_err(|_| INTERNAL)?;
    put(
        host,
        &export,
        export::MANIFEST_PATH.to_owned(),
        container,
        bound,
    )?;
    tracing::info!(
        provider = "cp-005",
        objects = count,
        containers = containers.len(),
        bytes = payload_bytes,
        skipped_delete_markers,
        "export: the package is stored"
    );
    Ok(ExportReport {
        export_id: export.to_vec(),
        manifest_digest: digest.to_vec(),
        objects: count,
        bytes: payload_bytes,
    }
    .encode_to_vec())
}

/// Stores container `n` of the package (a whole object or one part of one, in the host's order) and answers what the
/// manifest lists of it.
fn put_object(
    host: &dyn RecoveryCalls,
    scope: &PackageScope,
    export: &[u8; 16],
    o: &ExportObject,
    n: usize,
    bound: usize,
    chain: &mut PartChain,
) -> Result<PackageEntry, &'static str> {
    let refused = |what: &'static str| {
        move |e: export::BakError| {
            tracing::warn!(provider = "cp-005", reason = e.reason(), "{what}");
            MALFORMED
        }
    };
    // SEAM-24 INV-BAK-20: a logical object only: its meta and decoded payload frames, checked by the codec
    let bytes = export::encode_object(scope, o).map_err(refused(
        "export: the host gave an object that does not encode",
    ))?;
    // (S4.18 T5-1b) the host's parts form chains (in order, meta on part 0 only, lengths and digest of each object)
    chain
        .push(o)
        .map_err(refused("export: the host gave object parts out of chain"))?;
    let n = u64::try_from(n).map_err(|_| LIMIT)?;
    let (size, sha256) = put(host, export, export::object_path(n), bytes, bound)?;
    Ok(PackageEntry {
        bucket_name: chain.bucket().to_owned(),
        size,
        sha256,
        part: o.part,
        parts: o.parts,
    })
}

/// One `nvpv` `DISPATCH` of the export session: [`EXPORT`] runs [`build`], every other method the checkpoint
/// builder's session.
fn dispatch_export(
    method: u16,
    body: &[u8],
    release: [u8; 32],
    host: &dyn RecoveryCalls,
) -> Option<HandlerResult> {
    (method == EXPORT).then(|| build(body, release, host))
}

/// The host methods of the open session: nested in the open `DISPATCH`, each waiting at most [`NESTED_WAIT`].
struct HostCalls<'a> {
    requester: &'a Requester,
    family: u16,
}

impl RecoveryCalls for HostCalls<'_> {
    fn call(&self, method: u16, body: &[u8]) -> Result<Reply, RequestError> {
        self.requester
            .request(self.family, method, body, NESTED_WAIT)
    }
}

/// CP-005's side of one `nvpv` session with its host: (S4.18 T4-3d d2) the restore stager for `StageRestore`, the
/// export builder for [`EXPORT`], the checkpoint builder's [`RecoverySession`] for everything else.
#[derive(Debug)]
pub struct ExportingSession {
    inner: RecoverySession,
    requester: Requester,
    release: [u8; 32],
}

impl ExportingSession {
    /// A session calling host methods through `requester` as the admitted `release`.
    #[must_use]
    pub fn new(requester: Requester, release: [u8; 32]) -> Self {
        Self {
            inner: RecoverySession::new(requester.clone(), release),
            requester,
            release,
        }
    }
}

impl nvpv::Session for ExportingSession {
    fn dispatch(&mut self, family: u16, method: u16, body: &[u8]) -> HandlerResult {
        let host = HostCalls {
            requester: &self.requester,
            family,
        };
        // S4.18 T4-3d d2: the kernel's StageRestore runs the stager, Export the export builder
        match crate::stager::dispatch_stage(method, body, &host)
            .or_else(|| dispatch_export(method, body, self.release, &host))
        {
            Some(r) => r,
            None => self.inner.dispatch(family, method, body),
        }
    }

    fn config_apply(&mut self, family: u16, generation: u64, body: &[u8]) {
        self.inner.config_apply(family, generation, body);
    }
}

#[cfg(test)]
#[path = "export_builder_tests.rs"]
mod tests;
