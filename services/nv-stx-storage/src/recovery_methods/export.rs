//! S4.18 T5-1: storage's export host methods on the recovery session (SEAM-24 §3.6 `RecoveryHost::begin_export` /
//! `export_read`, §3.16 export package), called by CP-005 inside the kernel's `Export` `DISPATCH`
//! (`recovery_family::EXPORT`, sent by `recovery_host::runs` for an export `POST N/backups/{ck}/export` opened):
//!
//! - **`BeginExport`**: only an export the kernel opened and holds here ([`OpenExports`], recorded by the open's
//!   handler `scc_metadata::exports`, in the namespace it recorded; CP-005 names an export ID, never a namespace), whose
//!   ExportRecord is still `Open` and whose snapshot lease is unexpired. The answer is the export's ticket: the source
//!   namespace, its live profile and trust class, the source checkpoint (provenance), the snapshot TSO and this node.
//!   (S4.18 T5-1b, the SEAM-24 owner's rulings Q1 (a) and (a)-(d)) The answer names `object_max`, the package object
//!   bound from the checkpoint's own derivation (`ticket_object_max`), snapshotted for the export. Before answering,
//!   the size pass (CP-019 `export_oversize`, at the export's snapshot): any current object over
//!   [`export_payload_max`] of the effective bound refuses the whole export
//!   `ERR_LIMIT_EXCEEDED` before any package object is written, naming only the count and the limit (never a key), and
//!   closes it `Failed`.
//! - **`ExportRead`**: one page of the export's logical objects at its snapshot (CP-019 `export_page`), each converted
//!   to the package's [`ExportObject`]: bucket name, key, version ID (`null`, or the S3 `versionId` of a versioned
//!   bucket's current version, as data only), size, SHA-256 (the kernel checks the decoded payload against the
//!   version's `payload_sha256`), content type, user metadata, and the decoded payload in frames. (S4.18 T5-1b) An
//!   inline payload is the version's own; a pool payload is read through the GET engine
//!   ([`ExportPort::payload`]: an export-read context, `VersionSelector::Generation`, the snapshot held at the export's
//!   `T`), after which the export's lease is re-checked. Defence in depth: a page naming an object over
//!   [`export_payload_max`] of the snapshotted bound is `ERR_LIMIT_EXCEEDED` before any payload is read, and the export is closed
//!   `Failed`. The page's omitted delete-marker count is answered and held per page.
//!   No record byte, RecordId, envelope or key reference is in the answer (SEAM-24 INV-BAK-20, CT-BAK-29). The cursor is
//!   the kernel's: a page number whose start key the kernel holds; CP-005 never sees a metadata key. In the export's
//!   own destination bucket, backup repositories and export packages (a key with a `nvstx-bak` or `nvstx-exp`
//!   segment, which no destination prefix may contain) are not exported; the bucket's other objects are.
//! - **`PutExportObject`**: a package object (`export`, `manifest` or `obj/<n:016x>.xo`, never another path) written
//!   write-once under the export root (`<bucket>/<prefix>/nvstx-exp/v1/<export_id>/`) by the kernel's own publication,
//!   with the kernel's SHA-256 of the bytes checked against the request's; the kernel records each put's digest and
//!   size. The `manifest` put closes the export: the stored manifest must be the body this kernel signed, carrying the
//!   trailer it answered, and every listed entry and the header must be the bytes the kernel itself stored, and
//!   (S4.18 T5-1b) its `skipped_delete_markers` must be the sum the kernel answered over its pages; then the
//!   ExportRecord moves to `Completed` (manifest digest, object count, payload bytes), else to `Failed`.
//! - **`SignExportManifest`** (nv-stx6's `SignManifest` conditions, export domain): the kernel decodes the body
//!   (canonical, the export's tenant, namespace and ID, a 32-byte header digest), and signs
//!   `"nv-stx export-manifest v1"` ‖ SHA-256(body) with storage's svc leaf, once per export: a retry of the same body
//!   gets the same answer, another body is refused. No key material crosses.
//!
//! Every other method goes to the checkpoint methods ([`WithExports`]); the session refuses any method the family does
//! not declare (`recovery_family::HOST_METHODS`).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, OnceLock};

use nv_stx_backup::export::{
    self as xp, ExportManifest, ExportMetaPair, ExportObject, ExportObjectMeta,
};
use nv_stx_backup::recovery_family::{
    BEGIN_EXPORT, EXPORT_READ, PUT_EXPORT_OBJECT, SIGN_EXPORT_MANIFEST,
};
use nv_stx_backup::wire::{
    BeginExportRequest, ExportPage, ExportPut, ExportReadRequest, ExportTicket,
    PutExportObjectRequest, SignExportManifestRequest, SignManifestAnswer,
};
use nv_stx_cp_019_tikv_metadata::backup_export::{
    ExportClose, ExportOutcome, ExportPageRows, ExportedObject,
};
use nv_stx_errors::{ErrorCode, bak, err};
use nv_stx_metadata::records::backup_state::{ExportRecord, ExportState};
use nv_stx_metadata::records::publication::{EntryKind, PublicVersionKind};
use nv_stx_types::generation::NamespaceEpoch;
use nv_stx_types::id::{BackupPolicyId, CheckpointId, ExportId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::profile::NamespaceProfileRef;
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::version::{PublicVersionId, VersionToken};
use prost::Message as _;

use super::seal::BackupSealer;
use crate::recovery_host::RecoveryMethods;

/// The most objects one `ExportRead` answers (a smaller `limit` is honoured).
pub(crate) const PAGE_OBJECTS: u32 = 256;
/// The most payload bytes one `ExportRead` answers (the page stops before the object that would pass it; one object
/// alone is always answered, inline objects being bounded by B4).
pub(crate) const PAGE_BYTES: usize = 4 << 20;
/// The largest package object a `PutExportObject` takes: the repository object bound (SEAM-05 condition 8).
pub(crate) const OBJECT_MAX: usize = crate::exec::repository_write::OBJECT_MAX;

/// The bytes of a varint encoding `n`.
const fn varint_len(n: u64) -> usize {
    let mut len = 1;
    let mut rest = n >> 7;
    while rest > 0 {
        len += 1;
        rest >>= 7;
    }
    len
}

/// The bytes of one length-delimited protobuf field of `n` bytes: a one-byte key (every field number of the export
/// object bodies is below 16), the varint length, the bytes.
const fn field_len(n: usize) -> usize {
    1 + varint_len(n as u64) + n
}

/// The longest S3 `versionId` an export carries: `1` and the generation's 26 base32 digits (SEAM-02 §3.4, OD-DM-02 (a);
/// `PublicVersionId`'s text form), or `null`.
const VERSION_ID_MAX: usize = 1 + 26;
/// The NXBK container bytes around a kind-11 body: its header (an export object names no capability and no extension
/// TLV, so the smallest header) and the trailing SHA-256 (an export object carries no signed trailer).
const CONTAINER_OVERHEAD: usize =
    nv_stx_backup::container::HEADER_LEN_MIN + aws_lc_rs::digest::SHA256_OUTPUT_LEN;
/// The largest user metadata an ObjectVersion can hold, encoded: the record codec's R3 bound is `MAX_USER_METADATA`
/// bytes of names and values over at most as many entries (a name is at least one byte), and the encoding per byte of
/// that budget is largest for entries of a one-byte name and an empty value (a pair of one name field).
const USER_METADATA_MAX_ENCODED: usize =
    nv_stx_metadata::records::publication::MAX_USER_METADATA * field_len(field_len(1));
/// The largest `ExportObjectMeta` of any current object but its `size` field, from the record codec's bounds on what an
/// ObjectVersion can hold (SEAM-03 R3): the bucket name (`MAX_BUCKET_NAME_LEN`), the key (`ObjectKey::MAX_BYTES`), the
/// version ID, the SHA-256, the content type (`MAX_CONTENT_TYPE_LEN`) and the user metadata. Tags, rich metadata, an
/// ACL and retention are not exported.
const META_MAX_BUT_SIZE: usize =
    field_len(nv_stx_metadata::records::policy_state::MAX_BUCKET_NAME_LEN)
        + field_len(ObjectKey::MAX_BYTES)
        + field_len(VERSION_ID_MAX)
        + field_len(aws_lc_rs::digest::SHA256_OUTPUT_LEN)
        + field_len(nv_stx_metadata::records::publication::MAX_CONTENT_TYPE_LEN)
        + USER_METADATA_MAX_ENCODED;

/// The largest stored kind-11 container of a payload of `p` bytes: the container's own bytes, the worst-case meta
/// (with `size` = `p`, a varint) framed as `ExportObject` field 1, and the payload's frames of at most `FRAME_MAX`
/// bytes, each `ExportObject` field 2.
const fn package_object_max_len(p: usize) -> usize {
    let frame = nv_stx_backup::export::FRAME_MAX;
    let meta = META_MAX_BUT_SIZE + 1 + varint_len(p as u64);
    let last = p % frame;
    let frames = (p / frame) * field_len(frame) + if last > 0 { field_len(last) } else { 0 };
    CONTAINER_OVERHEAD + field_len(meta) + frames
}

/// (S4.18 T5-1b, the SEAM-24 owner's rulings Q1 (a) and (c)) The largest decoded payload one exported object may have
/// under the package object bound `object_max`: the largest `p` whose worst-case package object
/// ([`package_object_max_len`]: the container's header and digest, the largest meta any current object can carry and
/// the frames' prefixes) is at most `object_max` bytes, so every current object at or under it is stored whole as one
/// package object (multi-part objects over it are T5-1d). Derived from the codec's constants, never a literal; 0 for a
/// bound the empty worst-case object does not fit.
pub(crate) const fn export_payload_max(object_max: usize) -> usize {
    if package_object_max_len(0) > object_max {
        return 0;
    }
    // the overhead only grows with the payload, so a payload of object_max less its overhead at object_max fits; then
    // take every further byte that still fits
    let mut p = object_max.saturating_sub(package_object_max_len(object_max) - object_max);
    while package_object_max_len(p + 1) <= object_max {
        p += 1;
    }
    p
}

/// One export the kernel opened (module docs), as the open's handler recorded it.
#[derive(Clone, Debug)]
pub(crate) struct ExportBinding {
    pub(crate) scope: NamespaceScope,
    pub(crate) epoch: NamespaceEpoch,
    pub(crate) policy: BackupPolicyId,
    pub(crate) checkpoint: CheckpointId,
    pub(crate) seq: u64,
    pub(crate) barrier_ts: u64,
    pub(crate) snapshot_ts: u64,
    /// `<bucket>/<prefix>/nvstx-exp/v1/<export_id>/` (the ExportRecord's `export_root`).
    pub(crate) export_root: String,
    held: Arc<Mutex<Held>>,
}

/// What the kernel holds of a running export, shared by every clone of its binding.
#[derive(Debug, Default)]
struct Held {
    /// The start key of each page the kernel answered (page 0 starts at the namespace's first key).
    pages: Vec<Option<Vec<u8>>>,
    /// The digest of the one body this export's manifest was signed over, and the answer.
    signed: Option<([u8; 32], SignManifestAnswer)>,
    /// Each stored package object: its SHA-256 and size, as the kernel computed them.
    puts: BTreeMap<String, ([u8; 32], u64)>,
    /// (S4.18 T5-1b) The delete markers each answered page omitted, by page (a page read again replaces its count).
    skipped: BTreeMap<usize, u64>,
    /// (S4.18 T5-1b, the SEAM-24 owner's ruling (d)) The package object bound the `BeginExport` answer named
    /// (`ExportTicket.object_max`), snapshotted then: the size pass, the pages and every put are judged against its
    /// effective value, never a live B4 read later.
    object_max: Option<u32>,
}

impl ExportBinding {
    /// The binding of an export opened in `scope` at `epoch` (the open's facts).
    #[allow(
        clippy::too_many_arguments,
        reason = "one constructor of the open's own fields"
    )]
    pub(crate) fn new(
        scope: NamespaceScope,
        epoch: NamespaceEpoch,
        policy: BackupPolicyId,
        checkpoint: CheckpointId,
        seq: u64,
        barrier_ts: u64,
        snapshot_ts: u64,
        export_root: String,
    ) -> Self {
        Self {
            scope,
            epoch,
            policy,
            checkpoint,
            seq,
            barrier_ts,
            snapshot_ts,
            export_root,
            held: Arc::new(Mutex::new(Held {
                pages: vec![None],
                ..Held::default()
            })),
        }
    }

    /// The destination bucket's name: the export root's first segment.
    pub(crate) fn bucket(&self) -> &str {
        self.export_root
            .split_once('/')
            .map_or(self.export_root.as_str(), |(b, _)| b)
    }

    /// The bucket key of package path `path` (the export root without its bucket, then the path).
    pub(crate) fn bucket_key(&self, path: &str) -> String {
        let rel = self.export_root.split_once('/').map_or("", |(_, r)| r);
        format!("{rel}{path}")
    }
}

/// The exports the kernel opened and holds, by export ID (module docs). One per process: the open's handler records
/// into it and the session's methods serve from it.
#[derive(Debug, Default)]
pub(crate) struct OpenExports {
    held: Mutex<HashMap<[u8; 16], ExportBinding>>,
}

impl OpenExports {
    /// Holds `b` for `export` (the open's handler, a newly opened export only).
    pub(crate) fn insert(&self, export: ExportId, b: ExportBinding) {
        if let Ok(mut m) = self.held.lock() {
            m.insert(*export.as_bytes(), b);
        }
    }
    /// The held export `export`.
    pub(crate) fn get(&self, export: &ExportId) -> Option<ExportBinding> {
        self.held.lock().ok()?.get(export.as_bytes()).cloned()
    }
    /// Forgets `export` (closed, or found closed or expired).
    pub(crate) fn remove(&self, export: &ExportId) {
        if let Ok(mut m) = self.held.lock() {
            m.remove(export.as_bytes());
        }
    }
}

/// The process's [`OpenExports`]: the open's handler and the session's methods are built on separate start paths
/// (`serve.rs` wires the checkpoint attempts), so the export registry is the process's one instance here.
pub(crate) fn open_exports() -> Arc<OpenExports> {
    static EXPORTS: OnceLock<Arc<OpenExports>> = OnceLock::new();
    Arc::clone(EXPORTS.get_or_init(Arc::default))
}

/// CP-019 and the kernel's writer behind the methods (the product's is `product`; tests script one).
pub(crate) trait ExportPort: Send + Sync {
    /// This node.
    fn node(&self) -> [u8; 16];
    /// The ExportRecord `export` of `b`'s namespace now, and the namespace's live profile.
    ///
    /// # Errors
    /// The registered code to answer.
    fn record(
        &self,
        b: &ExportBinding,
        export: ExportId,
    ) -> Result<(Option<ExportRecord>, NamespaceProfileRef), ErrorCode>;
    /// One page of `export`'s objects after `after` (CP-019 `export_page`).
    ///
    /// # Errors
    /// The registered code to answer (`ERR_SNAPSHOT_EXPIRED` for a fenced lease).
    fn page(
        &self,
        b: &ExportBinding,
        export: ExportId,
        after: Option<&[u8]>,
        limit: u32,
        max_bytes: usize,
    ) -> Result<ExportPageRows, ErrorCode>;
    /// (S4.18 T5-1b) The package object bound to name in the `BeginExport` answer: the same derivation as the
    /// `OpenCheckpoint` answer's (`repository_write::ticket_object_max` of the engine's B4).
    fn object_max(&self) -> u32;
    /// (S4.18 T5-1b) How many current objects of `export` at its snapshot have a logical length over `limit` (CP-019
    /// `export_oversize`), not counting the destination bucket's repository and package keys (never exported).
    ///
    /// # Errors
    /// The registered code to answer (`ERR_SNAPSHOT_EXPIRED` for a fenced lease).
    fn oversize(&self, b: &ExportBinding, export: ExportId, limit: u64) -> Result<u64, ErrorCode>;
    /// (S4.18 T5-1b) The decoded payload of the pool object `o` of `export`: read through the GET engine under an
    /// export-read context, by `o`'s generation, in the snapshot held at the export's own `T`; at most `max` bytes.
    ///
    /// # Errors
    /// The registered code to answer (`ERR_SNAPSHOT_EXPIRED` for a fenced lease).
    fn payload(
        &self,
        b: &ExportBinding,
        export: ExportId,
        o: &ExportedObject,
        max: u64,
    ) -> Result<Vec<u8>, ErrorCode>;
    /// (S4.18 T5-1b) Whether `export`'s lease still protects its snapshot now (CP-019 `export_leased`), re-checked after
    /// a page's payload reads.
    ///
    /// # Errors
    /// `ERR_SNAPSHOT_EXPIRED` for a fenced lease; the registered code to answer.
    fn leased(&self, b: &ExportBinding, export: ExportId) -> Result<(), ErrorCode>;
    /// Stores `bytes` (SHA-256 `sha256`) write-once at bucket key `key` of `b`'s destination bucket.
    ///
    /// # Errors
    /// The registered code to answer.
    fn put(
        &self,
        b: &ExportBinding,
        export: ExportId,
        key: &str,
        bytes: &[u8],
        sha256: &[u8; 32],
    ) -> Result<ExportPut, ErrorCode>;
    /// The bytes now stored at bucket key `key` of `b`'s destination bucket, read back by the kernel.
    ///
    /// # Errors
    /// The registered code to answer.
    fn read_stored(
        &self,
        b: &ExportBinding,
        export: ExportId,
        key: &str,
    ) -> Result<Option<Vec<u8>>, ErrorCode>;
    /// Closes `export` with `outcome` (CP-019 `close_export`).
    ///
    /// # Errors
    /// The registered code to answer.
    fn close(
        &self,
        b: &ExportBinding,
        export: ExportId,
        outcome: ExportOutcome,
    ) -> Result<ExportClose, ErrorCode>;
}

/// The export host methods over `port` (module docs).
pub(crate) struct ExportMethods<P> {
    pub(crate) port: P,
    pub(crate) sealer: Option<Arc<BackupSealer>>,
    pub(crate) exports: Arc<OpenExports>,
}

impl<P> core::fmt::Debug for ExportMethods<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExportMethods").finish_non_exhaustive()
    }
}

fn export_of(b: &[u8]) -> Result<ExportId, ErrorCode> {
    <[u8; 16]>::try_from(b)
        .ok()
        .and_then(|b| ExportId::from_bytes(b).ok())
        .ok_or(err::ERR_MALFORMED_MESSAGE)
}

fn sha256(b: &[u8]) -> [u8; 32] {
    xp::sha256(b)
}

fn utf8(b: &[u8]) -> Result<String, ErrorCode> {
    // a non-UTF-8 content type or metadata value is no logical field the package can carry
    String::from_utf8(b.to_vec()).map_err(|_| err::ERR_FEATURE_PLANNED)
}

/// The S3 `versionId` an export carries for a version (data only: an importer never reuses it, the SEAM-24 owner's
/// ruling Q2): `null` for the null version, else the `1`-prefixed base32 of its generation (SEAM-02 §3.4; the mapping of
/// CP-019's `lb_adapter_resolve`).
///
/// # Errors
/// `ERR_FEATURE_PLANNED` for a public version kind the export does not know.
pub(crate) fn version_id(o: &ExportedObject) -> Result<String, ErrorCode> {
    match PublicVersionKind::try_from(o.version.public_version) {
        Ok(PublicVersionKind::Null) => Ok(PublicVersionId::Null.to_string()),
        Ok(PublicVersionKind::Versioned) => {
            Ok(PublicVersionId::Versioned(VersionToken::of(o.generation)).to_string())
        }
        _ => Err(err::ERR_FEATURE_PLANNED),
    }
}

/// Whether `o`'s payload is inline in its version (no pool records): the version names no manifest root.
pub(crate) fn is_inline(o: &ExportedObject) -> bool {
    o.version.manifest_root.is_none()
}

/// The package object of one exported version (module docs `ExportRead`) carrying its decoded `payload`, under the
/// effective package object bound `object_max`.
///
/// # Errors
/// `ERR_FEATURE_PLANNED` for a version the slice does not export (not an object, or a field the package cannot
/// carry); `ERR_LIMIT_EXCEEDED` for a payload over [`export_payload_max`] of `object_max` or a package object over
/// `object_max`; `BAK_REPOSITORY_INTEGRITY` for a payload that is not the version's length or digest, or a version
/// with no digest.
pub(crate) fn package_object(
    o: &ExportedObject,
    payload: &[u8],
    object_max: usize,
) -> Result<ExportObject, ErrorCode> {
    let v = &o.version;
    if v.kind != EntryKind::Object as i32 {
        return Err(err::ERR_FEATURE_PLANNED);
    }
    let version_id = version_id(o)?;
    let len = u64::try_from(payload.len()).map_err(|_| err::ERR_LIMIT_EXCEEDED)?;
    // SEAM-24 INV-BAK-20: (the owner's ruling Q1 (a)) one package object per object, never truncated
    if payload.len() > export_payload_max(object_max) {
        return Err(err::ERR_LIMIT_EXCEEDED);
    }
    let digest = sha256(payload);
    // SEAM-24 INV-BAK-20: the payload exported is the decoded object, whole, checked against its own committed digest
    // (a version with none is never exported unchecked)
    if len != v.logical_length || v.payload_sha256.as_slice() != digest.as_slice() {
        return Err(bak::BAK_REPOSITORY_INTEGRITY);
    }
    let user_metadata = v
        .user_metadata
        .iter()
        .map(|m| {
            Ok(ExportMetaPair {
                name: utf8(&m.name)?,
                value: utf8(&m.value)?,
            })
        })
        .collect::<Result<Vec<_>, ErrorCode>>()?;
    let object = ExportObject {
        meta: Some(ExportObjectMeta {
            bucket_name: utf8(&o.bucket_name)?,
            key: o.key.clone(),
            version_id,
            size: len,
            sha256: digest.to_vec(),
            content_type: utf8(&v.content_type)?,
            user_metadata,
            ..ExportObjectMeta::default()
        }),
        frames: xp::frames_of(payload),
    };
    // the derived limit's bound, checked: the stored container fits the package object bound
    if object.encoded_len().saturating_add(CONTAINER_OVERHEAD) > object_max {
        return Err(err::ERR_LIMIT_EXCEEDED);
    }
    Ok(object)
}

/// Whether a destination-bucket key is a backup repository's or an export package's: it has a segment that
/// `destination::RESERVED_SEGMENTS` reserves (`nvstx-bak`, `nvstx-exp`), which no destination prefix may contain.
pub(crate) fn is_repository_or_package_key(key: &[u8]) -> bool {
    key.split(|c| *c == b'/').any(|s| {
        nv_stx_backup::destination::RESERVED_SEGMENTS
            .iter()
            .any(|r| r.as_bytes() == s)
    })
}

fn page_of(cursor: &[u8]) -> Result<usize, ErrorCode> {
    if cursor.is_empty() {
        return Ok(0);
    }
    let b = <[u8; 8]>::try_from(cursor).map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
    usize::try_from(u64::from_be_bytes(b)).map_err(|_| err::ERR_MALFORMED_MESSAGE)
}

impl<P: ExportPort> ExportMethods<P> {
    /// The held export a request names (concealed otherwise).
    fn binding(&self, export: &[u8]) -> Result<(ExportId, ExportBinding), ErrorCode> {
        let export = export_of(export)?;
        // SEAM-24 INV-BAK-03: only an export the kernel opened, in the namespace it recorded
        let b = self
            .exports
            .get(&export)
            .ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
        Ok((export, b))
    }

    fn begin(&self, body: &[u8]) -> Result<Vec<u8>, ErrorCode> {
        let req = BeginExportRequest::decode(body).map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
        let (export, b) = self.binding(&req.export_id)?;
        let (record, profile) = self.port.record(&b, export)?;
        let Some(r) = record.filter(|r| r.state == ExportState::Open as i32) else {
            // closed, or gone: the kernel forgets it
            self.exports.remove(&export);
            return Err(err::ERR_CONCEALED_NOT_FOUND);
        };
        if r.checkpoint_id.as_slice() != b.checkpoint.as_bytes() || r.snapshot_ts != b.snapshot_ts {
            return Err(err::ERR_CONCEALED_NOT_FOUND);
        }
        // SEAM-24 INV-BAK-20: (the owner's ruling Q1 (a)) the whole selection is sized at the export's snapshot before
        // anything is written; any object over the limit refuses the export, naming only the count and the limit
        // SEAM-24 INV-BAK-20: (the owner's rulings (a), (b), (d)) the bound is snapshotted now, from the checkpoint's own
        // derivation; its one effective value sizes the export and every put of it
        let object_max = {
            let mut h = b.held.lock().map_err(|_| err::ERR_INTERNAL)?;
            *h.object_max.get_or_insert_with(|| self.port.object_max())
        };
        let limit = u64::try_from(export_payload_max(xp::effective_object_max(object_max)))
            .map_err(|_| err::ERR_INTERNAL)?;
        let oversize_count = self.port.oversize(&b, export, limit)?;
        if oversize_count > 0 {
            tracing::warn!(
                export = %export.to_text(),
                oversize_count,
                limit_bytes = limit,
                "recovery: an export holds objects over the export object limit; refused before any object is written"
            );
            self.abandon(export, &b, err::ERR_LIMIT_EXCEEDED);
            return Err(err::ERR_LIMIT_EXCEEDED);
        }
        tracing::info!(export = %export.to_text(), "recovery: an export begins");
        Ok(ExportTicket {
            export_id: export.as_bytes().to_vec(),
            tenant: b.scope.tenant.as_bytes().to_vec(),
            namespace: b.scope.namespace.as_bytes().to_vec(),
            checkpoint_id: b.checkpoint.as_bytes().to_vec(),
            seq: b.seq,
            barrier_ts: b.barrier_ts,
            snapshot_ts: b.snapshot_ts,
            profile_id: profile.profile_id.as_bytes().to_vec(),
            profile_version: profile.profile_version.get(),
            trust_class: trust_class_code(&profile),
            expires_at_tso_ms: r.expires_at_tso_ms,
            node: self.port.node().to_vec(),
            object_max,
        }
        .encode_to_vec())
    }

    fn read(&self, body: &[u8]) -> Result<Vec<u8>, ErrorCode> {
        let req = ExportReadRequest::decode(body).map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
        let (export, b) = self.binding(&req.export_id)?;
        let page = page_of(&req.cursor)?;
        let start = {
            let h = b.held.lock().map_err(|_| err::ERR_INTERNAL)?;
            // a page the kernel did not answer the start of is refused (the cursor is the kernel's)
            h.pages
                .get(page)
                .cloned()
                .ok_or(err::ERR_MALFORMED_MESSAGE)?
        };
        let limit = req.limit.clamp(1, PAGE_OBJECTS);
        let rows = self
            .port
            .page(&b, export, start.as_deref(), limit, PAGE_BYTES)?;
        // in the destination bucket, only backup repositories and export packages are skipped: the bucket may also
        // hold namespace data beside a `<prefix>/` destination
        let exported: Vec<&ExportedObject> = rows
            .objects
            .iter()
            .filter(|o| {
                !(o.bucket_name.as_slice() == b.bucket().as_bytes()
                    && is_repository_or_package_key(&o.key))
            })
            .collect();
        let bound = Self::bound(&b)?;
        let max = u64::try_from(export_payload_max(bound)).map_err(|_| err::ERR_INTERNAL)?;
        // SEAM-24 INV-BAK-20: (the owner's follow-up (1), defence in depth) a page meeting an object over the limit is
        // refused before any payload is read, and the export abandoned: never a partial package
        let over = exported
            .iter()
            .filter(|o| o.version.logical_length > max)
            .count();
        if over > 0 {
            tracing::warn!(
                export = %export.to_text(),
                oversize_count = over,
                limit_bytes = max,
                "recovery: an export page holds objects over the export object limit; the export is abandoned"
            );
            self.abandon(export, &b, err::ERR_LIMIT_EXCEEDED);
            return Err(err::ERR_LIMIT_EXCEEDED);
        }
        let mut objects = Vec::with_capacity(exported.len());
        let mut read_pool = false;
        for o in exported {
            let pooled;
            let payload: &[u8] = if is_inline(o) {
                &o.version.inline_payload
            } else {
                read_pool = true;
                pooled = self.port.payload(&b, export, o, max)?;
                &pooled
            };
            objects.push(package_object(o, payload, bound)?);
        }
        // SEAM-24 INV-BAK-05: (design (a)) the pool reads were at T only while the lease protected it throughout
        if read_pool {
            self.port.leased(&b, export)?;
        }
        b.held
            .lock()
            .map_err(|_| err::ERR_INTERNAL)?
            .skipped
            .insert(page, rows.skipped_delete_markers);
        let done = rows.next.is_none();
        let next_cursor = if done {
            Vec::new()
        } else {
            let mut h = b.held.lock().map_err(|_| err::ERR_INTERNAL)?;
            let n = page.checked_add(1).ok_or(err::ERR_LIMIT_EXCEEDED)?;
            if h.pages.len() == n {
                h.pages.push(rows.next.clone());
            }
            u64::try_from(n)
                .map_err(|_| err::ERR_LIMIT_EXCEEDED)?
                .to_be_bytes()
                .to_vec()
        };
        Ok(ExportPage {
            objects,
            next_cursor,
            done,
            skipped_delete_markers: rows.skipped_delete_markers,
        }
        .encode_to_vec())
    }

    /// The effective package object bound `b`'s `BeginExport` answered (its snapshot); `ERR_FAILED_PREREQUISITE`
    /// before that answer.
    fn bound(b: &ExportBinding) -> Result<usize, ErrorCode> {
        let h = b.held.lock().map_err(|_| err::ERR_INTERNAL)?;
        h.object_max
            .map(xp::effective_object_max)
            .ok_or(err::ERR_FAILED_PREREQUISITE)
    }

    /// Closes `export` `Failed` with `code` and forgets it (a refusal that ends it: no package can follow).
    fn abandon(&self, export: ExportId, b: &ExportBinding, code: ErrorCode) {
        let closed = self.port.close(
            b,
            export,
            ExportOutcome::Failed {
                code: code.name().unwrap_or("ERR_INTERNAL").to_owned(),
            },
        );
        self.exports.remove(&export);
        tracing::info!(export = %export.to_text(), closed = ?closed, "recovery: an export is abandoned");
    }

    fn sign(&self, body: &[u8]) -> Result<Vec<u8>, ErrorCode> {
        let req =
            SignExportManifestRequest::decode(body).map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
        let (export, b) = self.binding(&req.export_id)?;
        let sealer = self.sealer.as_ref().ok_or(err::ERR_FEATURE_NOT_INSTALLED)?;
        // the kernel builds the to-be-signed bytes from a body it decoded, canonical and naming this export's scope
        let m = ExportManifest::decode(req.manifest_body.as_slice())
            .map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
        if m.encode_to_vec() != req.manifest_body
            || m.export_id.as_slice() != export.as_bytes()
            || m.tenant.as_slice() != b.scope.tenant.as_bytes()
            || m.namespace.as_slice() != b.scope.namespace.as_bytes()
            || m.header_sha256.len() != 32
        {
            return Err(err::ERR_MALFORMED_MESSAGE);
        }
        let digest = sha256(&req.manifest_body);
        let mut h = b.held.lock().map_err(|_| err::ERR_INTERNAL)?;
        // SEAM-24 INV-BAK-22: one manifest per export; a retry gets the same answer, another body is refused
        if let Some((d, answer)) = &h.signed {
            if *d == digest {
                return Ok(answer.encode_to_vec());
            }
            return Err(err::ERR_REVISION_CONFLICT);
        }
        let answer = sealer.sign_export_manifest(&digest)?;
        tracing::info!(export = %export.to_text(), objects = m.count, "recovery: an export manifest is signed");
        let out = answer.encode_to_vec();
        h.signed = Some((digest, answer));
        Ok(out)
    }

    fn put(&self, body: &[u8]) -> Result<Vec<u8>, ErrorCode> {
        let req = PutExportObjectRequest::decode(body).map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
        let (export, b) = self.binding(&req.export_id)?;
        // SEAM-24 INV-BAK-27: a package path only, under this export's own root
        if !xp::is_package_path(&req.path) {
            return Err(err::ERR_MALFORMED_MESSAGE);
        }
        if req.bytes.len() > OBJECT_MAX {
            return Err(err::ERR_LIMIT_EXCEEDED);
        }
        let digest = sha256(&req.bytes);
        if req.sha256.as_slice() != digest.as_slice() {
            return Err(bak::BAK_REPOSITORY_INTEGRITY);
        }
        let size = u64::try_from(req.bytes.len()).map_err(|_| err::ERR_LIMIT_EXCEEDED)?;
        let manifest = req.path == xp::MANIFEST_PATH;
        if manifest {
            // the manifest is the body this kernel signed, with the trailer it answered (checked before it is stored)
            self.signed_manifest(&b, &req.bytes)?;
        }
        // SEAM-24 INV-BAK-20: (the owner's ruling (d)) every put is judged against the bound the ticket snapshotted, and a
        // put that fails mid-export ends it Failed: what was written is never in a package, no manifest follows
        let bound = Self::bound(&b)?;
        if req.bytes.len() > bound {
            tracing::warn!(
                export = %export.to_text(),
                size = req.bytes.len(),
                object_max = bound,
                "recovery: an export object over the ticket's bound; the export is abandoned"
            );
            self.abandon(export, &b, err::ERR_LIMIT_EXCEEDED);
            return Err(err::ERR_LIMIT_EXCEEDED);
        }
        let mut stored = self
            .port
            .put(&b, export, &b.bucket_key(&req.path), &req.bytes, &digest)
            .inspect_err(|code| {
                tracing::warn!(
                    export = %export.to_text(),
                    code = ?code,
                    "recovery: an export object put failed; the export is abandoned"
                );
                self.abandon(export, &b, *code);
            })?;
        // the answer names the package path CP-005 put, never the bucket key under the export root
        stored.path.clone_from(&req.path);
        b.held
            .lock()
            .map_err(|_| err::ERR_INTERNAL)?
            .puts
            .insert(req.path.clone(), (digest, size));
        if manifest {
            self.finish(export, &b, &req.bytes)?;
        }
        Ok(stored.encode_to_vec())
    }

    /// The manifest container `bytes` is the body this export's manifest was signed over, carrying that signature.
    fn signed_manifest(
        &self,
        b: &ExportBinding,
        bytes: &[u8],
    ) -> Result<ExportManifest, ErrorCode> {
        let c = nv_stx_backup::container::decode(bytes, &sha256)
            .map_err(|_| bak::BAK_REPOSITORY_INTEGRITY)?;
        let h = b.held.lock().map_err(|_| err::ERR_INTERNAL)?;
        let (digest, answer) = h.signed.as_ref().ok_or(err::ERR_FAILED_PREREQUISITE)?;
        let signed = c
            .trailer
            .as_ref()
            .is_some_and(|t| t.signature == answer.signature);
        if sha256(&c.body) != *digest || !signed {
            return Err(bak::BAK_REPOSITORY_INTEGRITY);
        }
        ExportManifest::decode(c.body.as_slice()).map_err(|_| bak::BAK_REPOSITORY_INTEGRITY)
    }

    /// Closes the export after its manifest was stored (module docs `PutExportObject`).
    fn finish(&self, export: ExportId, b: &ExportBinding, stored: &[u8]) -> Result<(), ErrorCode> {
        let checked = self.check_package(export, b, stored);
        let outcome = match &checked {
            Ok((digest, objects, bytes)) => ExportOutcome::Completed {
                manifest_digest: *digest,
                objects: *objects,
                bytes: *bytes,
            },
            Err(code) => ExportOutcome::Failed {
                code: code.name().unwrap_or("ERR_INTERNAL").to_owned(),
            },
        };
        let closed = self.port.close(b, export, outcome);
        self.exports.remove(&export);
        tracing::info!(
            export = %export.to_text(),
            completed = checked.is_ok(),
            closed = ?closed,
            "recovery: an export is closed"
        );
        checked?;
        match closed? {
            ExportClose::Closed => Ok(()),
            ExportClose::NotOpen => Err(err::ERR_CONCEALED_NOT_FOUND),
        }
    }

    /// The stored manifest read back by the kernel and checked against what the kernel itself stored: its digest, the
    /// header's and every listed object's SHA-256 and size. Returns the manifest digest, the count and payload bytes.
    fn check_package(
        &self,
        export: ExportId,
        b: &ExportBinding,
        put: &[u8],
    ) -> Result<([u8; 32], u64, u64), ErrorCode> {
        let integrity = bak::BAK_REPOSITORY_INTEGRITY;
        // SEAM-24 INV-BAK-22: the kernel's own readback, never CP-005's copy
        let stored = self
            .port
            .read_stored(b, export, &b.bucket_key(xp::MANIFEST_PATH))?
            .ok_or(integrity)?;
        if stored != put {
            return Err(integrity);
        }
        let m = self.signed_manifest(b, &stored)?;
        let h = b.held.lock().map_err(|_| err::ERR_INTERNAL)?;
        let listed = |path: &str, sha: &[u8], size: u64| {
            h.puts
                .get(path)
                .is_some_and(|(d, s)| d.as_slice() == sha && *s == size)
        };
        if !listed(xp::HEADER_PATH, &m.header_sha256, m.header_size)
            || u64::try_from(m.entries.len()).ok() != Some(m.count)
            || !m.entries.iter().all(|e| listed(&e.path, &e.sha256, e.size))
        {
            return Err(integrity);
        }
        // SEAM-24 INV-BAK-20: (the owner's follow-up (2)) the manifest's omitted delete markers are the kernel's own
        // sum over the pages it answered (the oracle; an importer only reports it)
        let skipped = h
            .skipped
            .values()
            .try_fold(0u64, |a, n| a.checked_add(*n))
            .ok_or(integrity)?;
        if m.skipped_delete_markers != skipped {
            tracing::warn!(
                export = %export.to_text(),
                manifest = m.skipped_delete_markers,
                answered = skipped,
                "recovery: an export manifest's delete-marker count is not the pages' sum"
            );
            return Err(integrity);
        }
        let digest = h.signed.as_ref().map(|(d, _)| *d).ok_or(integrity)?;
        drop(h);
        // and the package as an importer verifies it: the signature under this leaf, the Merkle root, the bucket list
        // and the header the manifest commits to, read back
        let header = self
            .port
            .read_stored(b, export, &b.bucket_key(xp::HEADER_PATH))?
            .ok_or(integrity)?;
        let anchor = self
            .sealer
            .as_ref()
            .and_then(|s| s.leaf_spki())
            .ok_or(err::ERR_FEATURE_NOT_INSTALLED)?;
        let v = xp::verify_package(&stored, &header, &anchor).map_err(|e| {
            tracing::warn!(export = %export.to_text(), reason = e.reason(), "recovery: an export package does not verify");
            e.code()
        })?;
        if v.manifest.digest != digest || v.header.snapshot_ts != b.snapshot_ts {
            return Err(integrity);
        }
        Ok((digest, m.count, m.payload_bytes))
    }

    /// Answers one export method, `None` for any other.
    pub(crate) fn handle(&self, method: u16, body: &[u8]) -> Option<Result<Vec<u8>, ErrorCode>> {
        Some(match method {
            BEGIN_EXPORT => self.begin(body),
            EXPORT_READ => self.read(body),
            SIGN_EXPORT_MANIFEST => self.sign(body),
            PUT_EXPORT_OBJECT => self.put(body),
            _ => return None,
        })
    }
}

/// The SEAM-24 trust class code of a namespace profile (1 trusted infrastructure, 2 confidential namespace).
fn trust_class_code(p: &NamespaceProfileRef) -> u32 {
    if matches!(
        p.trust_class,
        nv_stx_types::profile::TrustClass::ConfidentialNamespace
    ) {
        xp::TRUST_CLASS_CONFIDENTIAL_NAMESPACE
    } else {
        xp::TRUST_CLASS_TRUSTED_INFRASTRUCTURE
    }
}

/// The checkpoint methods `base` with the export methods in front (module docs).
pub(crate) struct WithExports<M, P> {
    pub(crate) base: M,
    pub(crate) export: ExportMethods<P>,
}

impl<M: RecoveryMethods, P: ExportPort> RecoveryMethods for WithExports<M, P> {
    fn handle(&self, method: u16, body: &[u8]) -> Result<Vec<u8>, ErrorCode> {
        match self.export.handle(method, body) {
            Some(answer) => answer,
            None => self.base.handle(method, body),
        }
    }
}

// the product port over the exec server's writer handles
mod product;

#[cfg(test)]
pub(crate) mod tests;
