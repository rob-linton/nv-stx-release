//! SEAM-24 §3.16: the namespace export package (S4.18 T5-1), its object bodies and their codec, shared by its writer
//! (CP-005, under the storage kernel's export) and its reader (T5-2 import, `nv-stxctl`).
//!
//! Package root `<bucket>/<prefix>/nvstx-exp/v1/<export_id>/` ([`export_root`]), every object an `NXBK` container
//! ([`crate::container`]) whose header names the source tenant and namespace, the export ID as its subject and the
//! source checkpoint's sequence:
//! - `export` (kind 10, [`HEADER_PATH`]): [`ExportHeader`], unsigned (the manifest commits to its digest);
//! - `obj/<n:016x>.xo` (kind 11, [`object_path`]): [`ExportObject`], the §3.16 logical fields and the decoded payload
//!   frames, unsigned (the manifest commits to each digest);
//! - `manifest` (kind 12, [`MANIFEST_PATH`]): [`ExportManifest`], every object's digest and size, the counts and the
//!   §3.10.3 Merkle root over the entries, with the signed trailer of storage's service leaf over
//!   [`MANIFEST_PREFIX`] ‖ SHA-256(body) ([`manifest_signing_input`]). The tag is distinct from the backup manifest's
//!   and the seal's (the SEAM-24 owner's ruling Q5, 21 November 2026), so no signature verifies as another's.
//!
//! Rules (each fail-closed):
//! - Logical content only (INV-BAK-20): the bodies carry no record bytes, envelope, key reference or RecordId; the
//!   payload is the decoded object.
//! - Explicit `none` (INV-BAK-08, OD-BAK-15 (a)): every container's `encryption_code` is `0x0201` and the header's
//!   `export_encryption` is `0x0201`; anything else is `BAK_SCHEMA_UNSUPPORTED`, never read as none (INV-BAK-09).
//! - One byte form (INV-BAK-22): a body is accepted only when it re-encodes to exactly the stored bytes. A field this
//!   build does not know (dropped by the decode) is `BAK_SCHEMA_UNSUPPORTED`, as is an unknown kind, format,
//!   capability or TLV of the container; a signature, digest, Merkle root, size or scope that does not verify is
//!   `BAK_REPOSITORY_INTEGRITY` ([`BakError`]).
//! - Trust: [`verify_package`] trusts only the operator-supplied anchor (INV-BAK-24, never trust-on-first-use).

use nv_stx_types::id::{ExportId, Id128, NamespaceId, TenantId};
use prost::Message;

use crate::container::{self, Container, ContainerError, ContainerHeader, ObjectKind};
use crate::destination::DestinationProfile;
use crate::verify::{self, TrailerCrypto, TrustAnchor};

#[path = "export_error.rs"]
mod error;
pub use error::BakError;

/// The export manifest's signing input prefix (distinct from [`crate::manifest::MANIFEST_PREFIX`] and
/// [`crate::manifest::SEAL_PREFIX`]).
pub const MANIFEST_PREFIX: &[u8] = b"nv-stx export-manifest v1";
/// The header's path under the export root.
pub const HEADER_PATH: &str = "export";
/// The manifest's path under the export root.
pub const MANIFEST_PATH: &str = "manifest";
/// `content_mode` `Logical`, the only mode (§3.16).
pub const CONTENT_MODE_LOGICAL: u32 = 1;
/// `export_encryption` and `encryption_code`: SEAM-02 §3.11 explicit `none` (OD-BAK-15 (a)).
pub const EXPORT_ENCRYPTION_NONE: u32 = 0x0201;
/// `scope.versions`: current versions only.
pub const VERSIONS_CURRENT: u32 = 1;
/// SEAM-02 §3.16 trust class codes.
pub const TRUST_CLASS_TRUSTED_INFRASTRUCTURE: u32 = 0x0001;
/// SEAM-02 §3.16 `confidential-namespace`.
pub const TRUST_CLASS_CONFIDENTIAL_NAMESPACE: u32 = 0x0002;
/// The largest payload frame of an export object.
pub const FRAME_MAX: usize = 64 * 1024;
/// (S4.18 T5-1b) The package object bound when a `BeginExport` answer names none (`object_max` 0, a host before
/// T5-1b): CP-005's checkpoint default, `part_bound(INLINE_MAX_DEFAULT)` = min(960 KiB, 128 KiB) (pinned equal by
/// CP-005's tests).
pub const OBJECT_MAX_FALLBACK: usize = 128 * 1024;

/// (S4.18 T5-1b, the SEAM-24 owner's ruling (b)) The one effective package object bound of an export whose ticket
/// names `object_max`: that bound, or [`OBJECT_MAX_FALLBACK`] for 0. Storage's size pass and CP-005's builder both take
/// it from here; neither derives its own.
#[must_use]
pub fn effective_object_max(object_max: u32) -> usize {
    match usize::try_from(object_max) {
        Ok(0) | Err(_) => OBJECT_MAX_FALLBACK,
        Ok(n) => n,
    }
}

/// The source checkpoint and the live snapshot the export read (SEAM-24 L1024; the owner's ruling Q7(b)).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ExportProvenance {
    #[prost(bytes = "vec", tag = "1")]
    pub checkpoint_id: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub seq: u64,
    #[prost(uint64, tag = "3")]
    pub barrier_ts: u64,
    #[prost(uint64, tag = "4")]
    pub snapshot_ts: u64,
}

/// What the operator selected.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ExportScope {
    /// Empty: every bucket of the namespace.
    #[prost(string, repeated, tag = "1")]
    pub buckets: Vec<String>,
    /// [`VERSIONS_CURRENT`].
    #[prost(uint32, tag = "2")]
    pub versions: u32,
}

/// Who wrote the package.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ExportWriter {
    /// CP-005's admitted release digest (32 bytes).
    #[prost(bytes = "vec", tag = "1")]
    pub provider_release: Vec<u8>,
    /// The storage node whose service leaf signs the manifest.
    #[prost(bytes = "vec", tag = "2")]
    pub node: Vec<u8>,
}

/// §3.16 `ExportHeader`, the kind-10 body.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ExportHeader {
    #[prost(bytes = "vec", tag = "1")]
    pub export_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub tenant: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub namespace: Vec<u8>,
    /// The source profile.
    #[prost(bytes = "vec", tag = "4")]
    pub profile_id: Vec<u8>,
    #[prost(uint64, tag = "5")]
    pub profile_version: u64,
    /// SEAM-02 §3.16 code.
    #[prost(uint32, tag = "6")]
    pub trust_class: u32,
    #[prost(message, optional, tag = "7")]
    pub provenance: Option<ExportProvenance>,
    #[prost(message, optional, tag = "8")]
    pub scope: Option<ExportScope>,
    /// [`CONTENT_MODE_LOGICAL`].
    #[prost(uint32, tag = "9")]
    pub content_mode: u32,
    /// [`EXPORT_ENCRYPTION_NONE`].
    #[prost(uint32, tag = "10")]
    pub export_encryption: u32,
    #[prost(message, optional, tag = "11")]
    pub writer: Option<ExportWriter>,
}

/// One name and value (user metadata, tags, selected rich metadata).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ExportMetaPair {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(string, tag = "2")]
    pub value: String,
}

/// Retention as the source held it (informational; the destination applies its own policy, I5).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ExportRetentionInfo {
    /// 0 none, 1 Compliance, 2 Governance.
    #[prost(uint32, tag = "1")]
    pub mode: u32,
    #[prost(uint64, optional, tag = "2")]
    pub retain_until_ms: Option<u64>,
    #[prost(bool, tag = "3")]
    pub legal_hold: bool,
}

/// The §3.16 logical object fields.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ExportObjectMeta {
    #[prost(string, tag = "1")]
    pub bucket_name: String,
    /// The object key's bytes.
    #[prost(bytes = "vec", tag = "2")]
    pub key: Vec<u8>,
    #[prost(string, tag = "3")]
    pub version_id: String,
    #[prost(uint64, tag = "4")]
    pub size: u64,
    /// SHA-256 of the decoded payload.
    #[prost(bytes = "vec", tag = "5")]
    pub sha256: Vec<u8>,
    #[prost(string, tag = "6")]
    pub content_type: String,
    #[prost(message, repeated, tag = "7")]
    pub user_metadata: Vec<ExportMetaPair>,
    #[prost(message, repeated, tag = "8")]
    pub tags: Vec<ExportMetaPair>,
    #[prost(message, repeated, tag = "9")]
    pub rich_metadata: Vec<ExportMetaPair>,
    /// Informational.
    #[prost(bytes = "vec", optional, tag = "10")]
    pub acl_descriptor_export: Option<Vec<u8>>,
    /// Informational.
    #[prost(message, optional, tag = "11")]
    pub retention_info: Option<ExportRetentionInfo>,
}

/// §3.16 kind-11 body: one logical object and its decoded payload frames, in order.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ExportObject {
    #[prost(message, optional, tag = "1")]
    pub meta: Option<ExportObjectMeta>,
    #[prost(bytes = "vec", repeated, tag = "2")]
    pub frames: Vec<Vec<u8>>,
}

/// One manifest entry: a stored kind-11 container.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ExportManifestEntry {
    #[prost(string, tag = "1")]
    pub path: String,
    /// SHA-256 of the stored container bytes.
    #[prost(bytes = "vec", tag = "2")]
    pub sha256: Vec<u8>,
    #[prost(uint64, tag = "3")]
    pub size: u64,
    /// The exported object's bucket name (one of the manifest's `buckets`).
    #[prost(string, tag = "4")]
    pub bucket_name: String,
}

/// §3.16 kind-12 body.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ExportManifest {
    #[prost(bytes = "vec", tag = "1")]
    pub export_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub tenant: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub namespace: Vec<u8>,
    /// SHA-256 of the stored kind-10 container.
    #[prost(bytes = "vec", tag = "4")]
    pub header_sha256: Vec<u8>,
    #[prost(uint64, tag = "5")]
    pub header_size: u64,
    /// `obj/0` .. `obj/count-1`, in order.
    #[prost(message, repeated, tag = "6")]
    pub entries: Vec<ExportManifestEntry>,
    #[prost(uint64, tag = "7")]
    pub count: u64,
    #[prost(uint64, tag = "8")]
    pub payload_bytes: u64,
    /// §3.10.3 over the entries' encodings.
    #[prost(bytes = "vec", tag = "9")]
    pub merkle_root: Vec<u8>,
    /// The entries' bucket names, strictly ascending: exactly the set of `entries[].bucket_name`.
    #[prost(string, repeated, tag = "10")]
    pub buckets: Vec<String>,
    /// (S4.18 T5-1b) The current delete markers the export omitted: the sum of its pages' counts, which the kernel
    /// checks at the manifest's put (an importer reports it and need not enforce it).
    #[prost(uint64, tag = "11")]
    pub skipped_delete_markers: u64,
}

/// A manifest that verified under the anchor: the export, its scope and the objects it lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedManifest {
    pub export_id: ExportId,
    /// The source tenant.
    pub tenant: TenantId,
    /// The source namespace.
    pub namespace: NamespaceId,
    /// The number of exported objects.
    pub count: u64,
    /// Each listed object, `obj/0` first.
    pub entries: Vec<ListedObject>,
    /// The entries' bucket names, strictly ascending.
    pub buckets: Vec<String>,
    /// SHA-256 and size of the stored header container.
    pub header: ([u8; 32], u64),
    /// The payload bytes of every object.
    pub payload_bytes: u64,
    /// The manifest digest: SHA-256 of its body.
    pub digest: [u8; 32],
}

/// One object a verified manifest lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedObject {
    /// `obj/<n:016x>.xo`.
    pub path: String,
    /// SHA-256 of the stored kind-11 container.
    pub sha256: [u8; 32],
    /// Size of the stored kind-11 container.
    pub size: u64,
    /// The object's bucket name.
    pub bucket_name: String,
}

/// The facts of a verified package's header (kind 10), bound to its signed manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderFacts {
    pub export_id: ExportId,
    /// The source tenant.
    pub tenant: TenantId,
    /// The source namespace.
    pub namespace: NamespaceId,
    /// [`TRUST_CLASS_TRUSTED_INFRASTRUCTURE`] or [`TRUST_CLASS_CONFIDENTIAL_NAMESPACE`].
    pub trust_class: u32,
    /// The source checkpoint (provenance).
    pub checkpoint_id: [u8; 16],
    /// The source checkpoint's sequence.
    pub seq: u64,
    /// The source checkpoint's barrier TSO.
    pub barrier_ts: u64,
    /// The export snapshot's TSO.
    pub snapshot_ts: u64,
    /// The decoded header body.
    pub header: ExportHeader,
}

/// A package whose signed manifest verified under the anchor and whose header is the one the manifest commits to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPackage {
    pub header: HeaderFacts,
    pub manifest: VerifiedManifest,
}

/// The scope every object of one package names: the source tenant and namespace, the export and the source
/// checkpoint's sequence (the container header's `checkpoint_seq`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackageScope {
    pub tenant: TenantId,
    pub namespace: NamespaceId,
    pub export_id: ExportId,
    pub seq: u64,
}

fn integrity(why: &'static str) -> BakError {
    BakError::RepositoryIntegrity(why)
}

fn unsupported(why: &'static str) -> BakError {
    BakError::SchemaUnsupported(why)
}

/// SHA-256 (the workspace crypto provider).
#[must_use]
pub fn sha256(b: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b).as_ref());
    out
}

/// The workspace provider's SHA-256 and ES256 for [`verify::verify_object`].
struct AwsLc;

impl TrailerCrypto for AwsLc {
    fn sha256(&self, b: &[u8]) -> [u8; 32] {
        sha256(b)
    }
    fn verify_es256(&self, point: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        aws_lc_rs::signature::UnparsedPublicKey::new(
            &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1,
            point,
        )
        .verify(msg, sig)
        .is_ok()
    }
}

/// The path of object `n` under the export root: `obj/<n:016x>.xo`.
#[must_use]
pub fn object_path(n: u64) -> String {
    format!("obj/{n:016x}.xo")
}

/// The object number of an `obj/<n:016x>.xo` path, `None` for any other.
#[must_use]
pub fn object_number(path: &str) -> Option<u64> {
    let hex = path.strip_prefix("obj/")?.strip_suffix(".xo")?;
    let lower = |c: u8| c.is_ascii_digit() || (b'a'..=b'f').contains(&c);
    (hex.len() == 16 && hex.bytes().all(lower))
        .then(|| u64::from_str_radix(hex, 16).ok())
        .flatten()
}

/// The export root `<bucket>/<prefix>/nvstx-exp/v1/<export_id>/` (§3.16; an empty prefix: `<bucket>/nvstx-exp/...`):
/// never under a repository root, whose segment `nvstx-bak` no prefix may contain (`destination::RESERVED_SEGMENTS`).
#[must_use]
pub fn export_root(bucket: &str, prefix: &str, export: ExportId) -> String {
    format!("{bucket}/{}", export_root_in(prefix, export))
}

/// [`export_root`] of a destination profile (its bucket and prefix).
#[must_use]
pub fn export_root_of(profile: &DestinationProfile, export: ExportId) -> String {
    export_root(profile.bucket.as_str(), &profile.prefix, export)
}

/// The export root's key inside its bucket: `<prefix>/nvstx-exp/v1/<export_id>/` (empty prefix: the bucket's root).
#[must_use]
pub fn export_root_in(prefix: &str, export: ExportId) -> String {
    if prefix.is_empty() {
        format!("nvstx-exp/v1/{export}/")
    } else {
        format!("{prefix}/nvstx-exp/v1/{export}/")
    }
}

/// Whether `path` is one a package holds: the header, the manifest or an object path.
#[must_use]
pub fn is_package_path(path: &str) -> bool {
    path == HEADER_PATH || path == MANIFEST_PATH || object_number(path).is_some()
}

/// What the storage leaf signs for an export manifest: [`MANIFEST_PREFIX`] ‖ `digest` (SHA-256 of the body).
#[must_use]
pub fn manifest_signing_input(digest: &[u8; 32]) -> Vec<u8> {
    [MANIFEST_PREFIX, digest.as_slice()].concat()
}

/// The §3.10.3 Merkle root over `entries` (each leaf is the entry's encoding; the fixed-width paths keep them
/// ascending in object order).
///
/// # Errors
/// `BAK_REPOSITORY_INTEGRITY` when the entries are not strictly ascending.
pub fn merkle_root(entries: &[ExportManifestEntry]) -> Result<[u8; 32], BakError> {
    let leaves: Vec<Vec<u8>> = entries.iter().map(Message::encode_to_vec).collect();
    let refs: Vec<&[u8]> = leaves.iter().map(Vec::as_slice).collect();
    container::merkle_root(&refs, &sha256).map_err(|_| integrity("manifest entries out of order"))
}

/// The class of a container refusal: unknown things are `BAK_SCHEMA_UNSUPPORTED`, the rest integrity.
fn container_refused(e: ContainerError) -> BakError {
    match e {
        ContainerError::UnknownKind(_) => unsupported("unknown object kind"),
        ContainerError::UnsupportedFormat { .. } => unsupported("unknown format version"),
        ContainerError::UnknownCapability(_) => unsupported("unknown required capability"),
        ContainerError::UnknownTlv(_) | ContainerError::ConfidentialTlv(_) => {
            unsupported("unknown TLV")
        }
        ContainerError::UnknownEncryption(_) => unsupported("unknown encryption code"),
        ContainerError::UnknownSignatureAlg(_) => unsupported("unknown signature algorithm"),
        _ => integrity("the container does not verify"),
    }
}

fn header_of(
    kind: ObjectKind,
    scope: &PackageScope,
    signed: bool,
) -> Result<ContainerHeader, BakError> {
    Ok(ContainerHeader {
        kind,
        flags: if signed {
            container::FLAG_SIGNED_TRAILER
        } else {
            0
        },
        tenant: scope.tenant,
        namespace: scope.namespace,
        subject: Id128::from_bytes(*scope.export_id.as_bytes())
            .map_err(|_| integrity("export id"))?,
        checkpoint_seq: scope.seq,
        // SEAM-24 INV-BAK-08: OD-BAK-15 (a) explicit none, written, never implied
        encryption_code: container::ENCRYPTION_NONE,
        required_caps: Vec::new(),
        ext: Vec::new(),
    })
}

/// Decodes `bytes` as a container of `kind` with explicit `none`, its body canonical as `M`.
fn decode_kind<M: Message + Default>(
    bytes: &[u8],
    kind: ObjectKind,
) -> Result<(Container, M), BakError> {
    let c = container::decode(bytes, &sha256).map_err(container_refused)?;
    if c.header.kind != kind {
        return Err(integrity("not the expected object kind"));
    }
    // SEAM-24 INV-BAK-09: (OD-BAK-15 (a)) a baseline export is never encrypted; nothing else reads as none
    if c.header.encryption_code != container::ENCRYPTION_NONE {
        return Err(unsupported("export encryption other than none"));
    }
    let m = M::decode(c.body.as_slice()).map_err(|_| integrity("the body does not decode"))?;
    // SEAM-24 INV-BAK-22: one byte form; a field this build does not know is dropped by the decode, so it shows here
    if m.encode_to_vec() != c.body {
        return Err(unsupported("unknown or non-canonical body field"));
    }
    Ok((c, m))
}

fn id16(b: &[u8], why: &'static str) -> Result<[u8; 16], BakError> {
    <[u8; 16]>::try_from(b).map_err(|_| integrity(why))
}

/// The package scope a container header names.
fn scope_of(h: &ContainerHeader) -> Result<PackageScope, BakError> {
    Ok(PackageScope {
        tenant: h.tenant,
        namespace: h.namespace,
        export_id: ExportId::from_bytes(*h.subject.as_bytes())
            .map_err(|_| integrity("export id"))?,
        seq: h.checkpoint_seq,
    })
}

/// Checks a header body against its container (module docs).
fn check_header(c: &Container, h: &ExportHeader) -> Result<(), BakError> {
    let s = scope_of(&c.header)?;
    // SEAM-24 INV-BAK-27: the body names the container's own tenant, namespace and export
    if id16(&h.export_id, "export_id")? != *s.export_id.as_bytes()
        || id16(&h.tenant, "tenant")? != *s.tenant.as_bytes()
        || id16(&h.namespace, "namespace")? != *s.namespace.as_bytes()
    {
        return Err(integrity("the header names another scope"));
    }
    if h.content_mode != CONTENT_MODE_LOGICAL {
        return Err(unsupported("content_mode"));
    }
    if h.export_encryption != EXPORT_ENCRYPTION_NONE {
        return Err(unsupported("export_encryption"));
    }
    if !matches!(
        h.trust_class,
        TRUST_CLASS_TRUSTED_INFRASTRUCTURE | TRUST_CLASS_CONFIDENTIAL_NAMESPACE
    ) {
        return Err(unsupported("trust_class"));
    }
    id16(&h.profile_id, "profile_id")?;
    let p = h
        .provenance
        .as_ref()
        .ok_or_else(|| integrity("provenance"))?;
    id16(&p.checkpoint_id, "provenance checkpoint_id")?;
    if p.seq != s.seq || p.snapshot_ts == 0 {
        return Err(integrity("provenance"));
    }
    let scope = h.scope.as_ref().ok_or_else(|| integrity("scope"))?;
    if scope.versions != VERSIONS_CURRENT {
        return Err(unsupported("scope.versions"));
    }
    let w = h.writer.as_ref().ok_or_else(|| integrity("writer"))?;
    if w.provider_release.len() != 32 || w.node.len() != 16 {
        return Err(integrity("writer"));
    }
    Ok(())
}

/// Checks an object body: its meta is present and its frames are exactly `size` bytes of `sha256`.
fn check_object(o: &ExportObject) -> Result<(), BakError> {
    let m = o.meta.as_ref().ok_or_else(|| integrity("object meta"))?;
    if m.bucket_name.is_empty() || m.key.is_empty() || m.sha256.len() != 32 {
        return Err(integrity("object meta"));
    }
    if o.frames.iter().any(|f| f.is_empty() || f.len() > FRAME_MAX) {
        return Err(integrity("payload frame"));
    }
    let mut d = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    let mut len = 0u64;
    for f in &o.frames {
        d.update(f);
        len = len.saturating_add(u64::try_from(f.len()).unwrap_or(u64::MAX));
    }
    // SEAM-24 INV-BAK-20: the payload is the decoded object, whole: its length and digest are the listed ones
    if len != m.size || d.finish().as_ref() != m.sha256.as_slice() {
        return Err(integrity("payload digest"));
    }
    Ok(())
}

/// The kind-10 container of `h` (unsigned) for `scope`.
///
/// # Errors
/// As [`decode_header`] would refuse the result.
pub fn encode_header(scope: &PackageScope, h: &ExportHeader) -> Result<Vec<u8>, BakError> {
    let c = Container {
        header: header_of(ObjectKind::ExportHeader, scope, false)?,
        body: h.encode_to_vec(),
        trailer: None,
    };
    check_header(&c, h)?;
    container::encode(&c, &sha256).map_err(container_refused)
}

/// The ExportHeader of a stored kind-10 container (module docs).
///
/// # Errors
/// `BAK_REPOSITORY_INTEGRITY` or `BAK_SCHEMA_UNSUPPORTED`.
pub fn decode_header(bytes: &[u8]) -> Result<ExportHeader, BakError> {
    let (c, h) = decode_kind::<ExportHeader>(bytes, ObjectKind::ExportHeader)?;
    check_header(&c, &h)?;
    Ok(h)
}

/// The decoded payload `payload` as frames of at most [`FRAME_MAX`] bytes (none for an empty payload).
#[must_use]
pub fn frames_of(payload: &[u8]) -> Vec<Vec<u8>> {
    payload.chunks(FRAME_MAX).map(<[u8]>::to_vec).collect()
}

/// The kind-11 container of `o` (unsigned) for `scope`.
///
/// # Errors
/// As [`decode_object`] would refuse the result.
pub fn encode_object(scope: &PackageScope, o: &ExportObject) -> Result<Vec<u8>, BakError> {
    check_object(o)?;
    let c = Container {
        header: header_of(ObjectKind::ExportObject, scope, false)?,
        body: o.encode_to_vec(),
        trailer: None,
    };
    container::encode(&c, &sha256).map_err(container_refused)
}

/// The ExportObject of a stored kind-11 container, its payload checked against its listed size and digest.
///
/// # Errors
/// `BAK_REPOSITORY_INTEGRITY` or `BAK_SCHEMA_UNSUPPORTED`.
pub fn decode_object(bytes: &[u8]) -> Result<ExportObject, BakError> {
    let (_, o) = decode_kind::<ExportObject>(bytes, ObjectKind::ExportObject)?;
    check_object(&o)?;
    Ok(o)
}

/// The manifest body of a package of `scope` whose stored header container is `header` and whose stored object
/// containers are `objects` as `(bucket name, size, SHA-256)` (object `n` at index `n`), carrying `payload_bytes`.
///
/// # Errors
/// `BAK_REPOSITORY_INTEGRITY` when a count overflows or a bucket name is empty.
pub fn manifest_body(
    scope: &PackageScope,
    header: &[u8],
    objects: &[(String, u64, [u8; 32])],
    payload_bytes: u64,
) -> Result<ExportManifest, BakError> {
    if objects.iter().any(|(b, _, _)| b.is_empty()) {
        return Err(integrity("entry bucket_name"));
    }
    let entries: Vec<ExportManifestEntry> = objects
        .iter()
        .enumerate()
        .map(|(n, (bucket, size, digest))| ExportManifestEntry {
            path: object_path(u64::try_from(n).unwrap_or(u64::MAX)),
            sha256: digest.to_vec(),
            size: *size,
            bucket_name: bucket.clone(),
        })
        .collect();
    let buckets: Vec<String> = objects
        .iter()
        .map(|(b, _, _)| b.clone())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    let merkle_root = merkle_root(&entries)?.to_vec();
    Ok(ExportManifest {
        export_id: scope.export_id.as_bytes().to_vec(),
        tenant: scope.tenant.as_bytes().to_vec(),
        namespace: scope.namespace.as_bytes().to_vec(),
        header_sha256: sha256(header).to_vec(),
        header_size: u64::try_from(header.len()).map_err(|_| integrity("header size"))?,
        count: u64::try_from(entries.len()).map_err(|_| integrity("count"))?,
        entries,
        payload_bytes,
        merkle_root,
        buckets,
        skipped_delete_markers: 0,
    })
}

/// The kind-12 container of the manifest `body` (its encoding) for `scope`, carrying the signed `trailer` the storage
/// leaf answered for it.
///
/// # Errors
/// `BAK_REPOSITORY_INTEGRITY` for a body that does not name `scope`, or a trailer the container refuses.
pub fn encode_manifest(
    scope: &PackageScope,
    body: Vec<u8>,
    trailer: container::SignedTrailer,
) -> Result<Vec<u8>, BakError> {
    let c = Container {
        header: header_of(ObjectKind::ExportManifest, scope, true)?,
        body,
        trailer: Some(trailer),
    };
    // the signed body names the header's scope (container::signing_input refuses another)
    container::signing_input(&c.header, &c.body, &sha256).map_err(container_refused)?;
    container::encode(&c, &sha256).map_err(container_refused)
}

/// Verifies a stored package: its kind-12 manifest container under the operator's anchor (DER SubjectPublicKeyInfo of
/// an ECDSA P-256 key), then the kind-10 header container against the digest and size the signed manifest commits to
/// (recomputed over the given bytes before any header field is read), then the header itself, which must name the
/// manifest's export, tenant and namespace.
///
/// # Errors
/// `BAK_REPOSITORY_INTEGRITY` for a bad signature, signer, root, digest, count, bucket list, header digest or scope;
/// `BAK_SCHEMA_UNSUPPORTED` for an unknown kind, format, capability, TLV, encryption or body field.
pub fn verify_package(
    manifest_container: &[u8],
    header_container: &[u8],
    anchor_spki_der: &[u8],
) -> Result<VerifiedPackage, BakError> {
    let manifest = verify_manifest(manifest_container, anchor_spki_der)?;
    // SEAM-24 INV-BAK-20: the header is the one the signed manifest commits to, checked before it is decoded
    let size = u64::try_from(header_container.len()).map_err(|_| integrity("header size"))?;
    if sha256(header_container) != manifest.header.0 || size != manifest.header.1 {
        return Err(integrity("not the header the manifest commits to"));
    }
    let header = decode_header(header_container)?;
    // decode_header checked the body against its container; the container must name the manifest's scope
    if id16(&header.export_id, "export_id")? != *manifest.export_id.as_bytes()
        || id16(&header.tenant, "tenant")? != *manifest.tenant.as_bytes()
        || id16(&header.namespace, "namespace")? != *manifest.namespace.as_bytes()
    {
        return Err(integrity("the header names another export"));
    }
    let p = header
        .provenance
        .as_ref()
        .ok_or_else(|| integrity("provenance"))?;
    let facts = HeaderFacts {
        export_id: manifest.export_id,
        tenant: manifest.tenant,
        namespace: manifest.namespace,
        trust_class: header.trust_class,
        checkpoint_id: id16(&p.checkpoint_id, "provenance checkpoint_id")?,
        seq: p.seq,
        barrier_ts: p.barrier_ts,
        snapshot_ts: p.snapshot_ts,
        header: header.clone(),
    };
    Ok(VerifiedPackage {
        header: facts,
        manifest,
    })
}

/// Verifies a stored kind-12 container under the anchor: the container, the canonical body, the signature over
/// [`manifest_signing_input`], the listed paths (`obj/0` up, contiguous, exactly `count`), the digests, the bucket
/// list and the recomputed Merkle root. Callers go through [`verify_package`], which also binds the header.
fn verify_manifest(
    manifest_container: &[u8],
    anchor_spki_der: &[u8],
) -> Result<VerifiedManifest, BakError> {
    // SEAM-24 INV-BAK-24: only the operator-supplied anchor is trusted, never a key the object names
    let anchor =
        TrustAnchor::from_spki_der(anchor_spki_der).map_err(|_| integrity("trust anchor"))?;
    let (c, m) = decode_kind::<ExportManifest>(manifest_container, ObjectKind::ExportManifest)?;
    // SEAM-24 INV-BAK-20: the signature over the export tag only (container::signing_input); a backup manifest's or a
    // seal's signature over the same digest never verifies here
    verify::verify_object(manifest_container, &anchor, &AwsLc).map_err(|r| match r {
        verify::Refused::Container(e) => container_refused(e),
        verify::Refused::NotTheAnchor => integrity("signed by a key other than the anchor"),
        verify::Refused::BadSignature => integrity("bad signature"),
    })?;
    let s = scope_of(&c.header)?;
    let count = usize::try_from(m.count).map_err(|_| integrity("count"))?;
    if m.entries.len() != count {
        return Err(integrity("count"));
    }
    let mut entries = Vec::with_capacity(count);
    for (n, e) in m.entries.iter().enumerate() {
        if object_number(&e.path) != u64::try_from(n).ok() {
            return Err(integrity("entry path"));
        }
        let d = <[u8; 32]>::try_from(e.sha256.as_slice()).map_err(|_| integrity("entry digest"))?;
        // SEAM-24 INV-BAK-27: every entry names one of the listed buckets
        if m.buckets.binary_search(&e.bucket_name).is_err() {
            return Err(integrity("entry bucket_name not listed"));
        }
        entries.push(ListedObject {
            path: e.path.clone(),
            sha256: d,
            size: e.size,
            bucket_name: e.bucket_name.clone(),
        });
    }
    // buckets[] strictly ascending (unique), non-empty names, each named by some entry
    if m.buckets.iter().any(String::is_empty)
        || m.buckets.windows(2).any(|w| w[0] >= w[1])
        || m.buckets
            .iter()
            .any(|b| !m.entries.iter().any(|e| &e.bucket_name == b))
    {
        return Err(integrity("bucket list"));
    }
    if merkle_root(&m.entries)?.as_slice() != m.merkle_root.as_slice() {
        return Err(integrity("merkle root"));
    }
    let header =
        <[u8; 32]>::try_from(m.header_sha256.as_slice()).map_err(|_| integrity("header digest"))?;
    Ok(VerifiedManifest {
        export_id: s.export_id,
        tenant: s.tenant,
        namespace: s.namespace,
        count: m.count,
        entries,
        buckets: m.buckets.clone(),
        header: (header, m.header_size),
        payload_bytes: m.payload_bytes,
        digest: sha256(&c.body),
    })
}

/// Checks one stored package object against the verified manifest's entry for it (`path`'s digest and size), the
/// header against the manifest's header digest.
///
/// # Errors
/// `BAK_REPOSITORY_INTEGRITY` when the bytes are not the listed ones, or the path is not listed.
pub fn check_listed(m: &VerifiedManifest, path: &str, stored: &[u8]) -> Result<(), BakError> {
    let size = u64::try_from(stored.len()).unwrap_or(u64::MAX);
    let want = if path == HEADER_PATH {
        Some(m.header)
    } else {
        object_number(path)
            .and_then(|n| usize::try_from(n).ok())
            .and_then(|n| m.entries.get(n))
            .map(|e| (e.sha256, e.size))
    };
    match want {
        Some((d, s)) if d == sha256(stored) && s == size => Ok(()),
        _ => Err(integrity("not the listed object")),
    }
}

#[cfg(test)]
#[path = "export_tests.rs"]
mod tests;
