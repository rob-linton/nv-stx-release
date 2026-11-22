//! The `NXBK` common container (SEAM-24 §3.10.2): the frame every repository and export object is stored in, and the
//! Merkle root of §3.10.3. S4.18 (WP-D3-18) task 3, the codec half: deterministic bytes (a repeated write of one key is
//! byte-identical, INV-BAK-22) and a decode that refuses every byte §3.10.2 refuses and detects corruption through
//! `header_crc32c` and the `object_sha256` trailer.
//!
//! Layout (all integers big-endian): `magic` "NXBK", `object_kind` u8, `format_major` u8 (1), `format_minor` u16 (0),
//! `header_len` u16 (80..=4,096), `flags` u16, `tenant_id` [16], `namespace_id` [16], `repository_id` [16] (the
//! `export_id` for kinds 10-12), `checkpoint_seq` u64, `encryption_code` u16, `required_caps_count` u16 and the caps,
//! `ext_len` u32 and the TLVs, `header_crc32c` u32 over the header's preceding bytes; then the body; then
//! `object_sha256` over every preceding stored byte.
//!
//! Rules this codec decides (each fail-closed; stated where §3.10.2 leaves the choice open):
//! - `header_len` is exactly the header's content: no padding, so one container has one encoding.
//! - The tenant, namespace and repository (or export) IDs are never zero (INV-BAK-27).
//! - `encryption_code` is `0x0201` (explicit none) or `0x0203` (`aes-256-gcm-seg-v1`); `0x0000`, another family or
//!   an unknown code is refused, never read as none (INV-BAK-09). `flags` bit 0 is set exactly when the code is not
//!   `0x0201`, and TLV `0x0001` (`backup_dek_envelope`) is present exactly when it is set.
//! - `flags` bit 1 (signed trailer) is required on kind 2 (manifest, §3.11 "with signed trailer") and kind 8 (seal, "signed
//!   by the storage service identity"), and allowed on any other kind. Every other flag bit is zero.
//!
//! **The signed trailer** (layout defined here by the SEAM-24 owner, S4.18; the seam row follows in the docs PR). With
//! bit 1 the stored bytes are `header ‖ body ‖ trailer ‖ object_sha256`, and the trailer is
//! `sig_alg` u16 (1 = ECDSA P-256 with SHA-256, ASN.1 DER: SEAM-13's service-leaf ES256; OD-BAK-04 (a)) ‖
//! `signer_spki_sha256` [32] (SHA-256 of the signer's DER SubjectPublicKeyInfo) ‖ `sig_len` u16 (1..=[`SIGNATURE_MAX`]) ‖
//! `signature` ‖ `trailer_len` u32 (the trailer's own length, last, so a reader finds it from the end). The signature
//! is over [`signing_input`], which for a manifest and a seal is exactly nv-stx7's SEAM-13 domain-tagged input (S4.18
//! T2-1d-3a): kind 2 [`crate::manifest::manifest_signing_input`] of the body's commitment, kind 8
//! [`crate::manifest::seal_signing_input`] of the body's acceptance. The body must then be the one canonical protobuf
//! form of a manifest (an acceptance) whose sequence (and, for a manifest, tenant, namespace and repository) are the
//! header's, so the header stays bound through the signed body. Every other kind signs [`SIGNING_CONTEXT`] ‖ the header
//! bytes (bit 1 set, CRC included) ‖ the body. This crate
//! never verifies it (no crypto dependency): the caller checks the signer against an operator-supplied trust anchor and
//! verifies the signature (SEAM-24 §3.14.1: never trust on first use). `object_sha256` also covers the trailer.
//! - `required_caps`: no capability is registered yet, so any listed capability is unknown and refused
//!   (INV-BAK-09, [ARCH] MVP §4 L333).
//! - TLVs are strictly ascending by type (one encoding, no duplicate). Known types: `0x0001` `backup_dek_envelope`
//!   and `0x0002` `part_mode` (one byte, 1 `Full` or 2 `Delta`, kind 4 only). The confidential range
//!   `0x8000..=0x8FFF` is refused by this baseline build, and so is any other type.
//!
//! The SHA-256 is the caller's (`sha256`): this crate has no crypto dependency, as nv-stx-format and nv-stx-metadata
//! take theirs (aws-lc-rs is the workspace's crypto provider, SEAM-01 INV-WS-10). The body is opaque here: a kind's
//! body codec, and the AEAD of an encrypted body, are their own slices.

use nv_stx_format::crc32c::crc32c;
use nv_stx_types::id::{Id128, NamespaceId, TenantId};

/// `magic`: "NXBK".
pub const NXBK_MAGIC: [u8; 4] = *b"NXBK";
/// `format_major` this codec reads and writes (a new major is a new `v2/` repository prefix, §5).
pub const FORMAT_MAJOR: u8 = 1;
/// `format_minor` this codec writes; it reads minor 0 only (no minor change is defined).
pub const FORMAT_MINOR: u16 = 0;
/// The smallest header: the 72 fixed bytes, an empty caps list, `ext_len` 0 and the CRC.
pub const HEADER_LEN_MIN: usize = 80;
/// The largest header.
pub const HEADER_LEN_MAX: usize = 4096;
/// `flags` bit 0: the body is AEAD ciphertext.
pub const FLAG_BODY_ENCRYPTED: u16 = 1 << 0;
/// `flags` bit 1: the object carries a signed trailer (module doc), required on kinds 2 and 8.
pub const FLAG_SIGNED_TRAILER: u16 = 1 << 1;
/// Trailer `sig_alg` 1: ECDSA P-256 with SHA-256, ASN.1 DER signature (ES256, SEAM-13's service leaf).
pub const SIG_ALG_ECDSA_P256_SHA256: u16 = 1;
/// The longest signature a trailer carries.
pub const SIGNATURE_MAX: usize = 256;
/// The domain separation prefix of a trailer's signing input.
pub const SIGNING_CONTEXT: &[u8] = b"nv-stx/bak/nxbk-trailer/v1\0";
/// A trailer's bytes other than the signature: `sig_alg`, the signer digest, `sig_len` and `trailer_len`.
pub(crate) const TRAILER_FIXED: usize = 2 + 32 + 2 + 4;
/// SEAM-02 §3.11 encryption family: explicit `none`.
pub const ENCRYPTION_NONE: u16 = 0x0201;
/// SEAM-02 §3.11 encryption family: `aes-256-gcm-seg-v1`.
pub const ENCRYPTION_AES_256_GCM_SEG_V1: u16 = 0x0203;
/// TLV `backup_dek_envelope` (the wrapped DEK, key version and wrap algorithm of an encrypted body).
pub const TLV_BACKUP_DEK_ENVELOPE: u16 = 0x0001;
/// TLV `part_mode` of a snapshot part: 1 `Full`, 2 `Delta`.
pub const TLV_PART_MODE: u16 = 0x0002;
/// The TLV types reserved for the confidential layer (freshness anchor, recipient).
pub const TLV_CONFIDENTIAL: core::ops::RangeInclusive<u16> = 0x8000..=0x8FFF;
/// The empty Merkle root's preimage (§3.10.3).
pub const MERKLE_EMPTY_PREIMAGE: &[u8] = b"NXBK-empty";

const FIXED: usize = 72;

/// `object_kind` (§3.10.2); any other value is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ObjectKind {
    /// 1 RepositoryDescriptor.
    Repository = 1,
    /// 2 BackupManifest.
    Manifest = 2,
    /// 3 Segment.
    Segment = 3,
    /// 4 SnapshotPart.
    SnapshotPart = 4,
    /// 5 InventoryPart.
    InventoryPart = 5,
    /// 6 DataRecord.
    DataRecord = 6,
    /// 7 LedgerEntry.
    LedgerEntry = 7,
    /// 8 Seal.
    Seal = 8,
    /// 9 SyncSegment.
    SyncSegment = 9,
    /// 10 Export header.
    ExportHeader = 10,
    /// 11 Export object.
    ExportObject = 11,
    /// 12 Export manifest.
    ExportManifest = 12,
    /// 13 EnvelopePart (S4.18 T2-1e-2, the SEAM-24 owner's ruling of 17 November 2026): the `WRAPPED_DEK` envelopes of
    /// one checkpoint's encrypted records ([`crate::envelope`]), in the attempt's prefix.
    EnvelopePart = 13,
}

impl ObjectKind {
    /// The kind of a stored `object_kind` byte, `None` for any other value.
    #[must_use]
    pub const fn from_u8(b: u8) -> Option<Self> {
        Some(match b {
            1 => Self::Repository,
            2 => Self::Manifest,
            3 => Self::Segment,
            4 => Self::SnapshotPart,
            5 => Self::InventoryPart,
            6 => Self::DataRecord,
            7 => Self::LedgerEntry,
            8 => Self::Seal,
            9 => Self::SyncSegment,
            10 => Self::ExportHeader,
            11 => Self::ExportObject,
            12 => Self::ExportManifest,
            13 => Self::EnvelopePart,
            _ => return None,
        })
    }
}

/// One `ext` TLV.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tlv {
    /// Its type.
    pub ty: u16,
    /// Its value (at most `u16::MAX` bytes).
    pub value: Vec<u8>,
}

/// An `NXBK` header, without the derived fields (`magic`, the format version, `header_len`, the counts and the CRC).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainerHeader {
    /// What the object is.
    pub kind: ObjectKind,
    /// `flags`; bit 0 must agree with `encryption_code`.
    pub flags: u16,
    /// The source tenant.
    pub tenant: TenantId,
    /// The source namespace.
    pub namespace: NamespaceId,
    /// The repository (kinds 1-9) or the export (kinds 10-12).
    pub subject: Id128,
    /// The checkpoint sequence, 0 when not applicable.
    pub checkpoint_seq: u64,
    /// SEAM-02 §3.11 encryption code of the body.
    pub encryption_code: u16,
    /// Capabilities a reader must hold (none is registered yet).
    pub required_caps: Vec<u16>,
    /// The `ext` TLVs, strictly ascending by type.
    pub ext: Vec<Tlv>,
}

/// A signed trailer (module doc). Decoding checks its shape only; the caller verifies the signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedTrailer {
    /// `sig_alg`: [`SIG_ALG_ECDSA_P256_SHA256`].
    pub alg: u16,
    /// SHA-256 of the signer's DER SubjectPublicKeyInfo.
    pub signer_spki_sha256: [u8; 32],
    /// The signature over [`signing_input`].
    pub signature: Vec<u8>,
}

/// A whole `NXBK` object: its header, its (opaque) body and, with `flags` bit 1, its signed trailer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Container {
    /// The header.
    pub header: ContainerHeader,
    /// The body bytes, stored as given (ciphertext when bit 0 is set).
    pub body: Vec<u8>,
    /// The signed trailer: present exactly when `flags` bit 1 is set.
    pub trailer: Option<SignedTrailer>,
}

/// Why a container was not encoded or decoded. Nothing is returned that the caller may use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ContainerError {
    /// Fewer bytes than a header, its stated length and the trailer need.
    Truncated,
    /// `magic` is not "NXBK".
    BadMagic,
    /// `object_kind` is not 1..=13.
    UnknownKind(u8),
    /// `format_major` is not 1, or `format_minor` not 0.
    UnsupportedFormat { major: u8, minor: u16 },
    /// `header_len` is outside 80..=4,096 or is not the header's exact length.
    BadHeaderLen(usize),
    /// A flag bit other than 0 and 1 is set, or bit 0 disagrees with the code.
    BadFlags(u16),
    /// A kind that must be signed (2, 8, 12) does not set bit 1, or bit 1 and the trailer disagree.
    TrailerRequired,
    /// The trailer's lengths do not add up or its signature length is outside 1..=256.
    BadTrailer,
    /// The trailer names a signature algorithm this build does not verify.
    UnknownSignatureAlg(u16),
    /// A tenant, namespace or repository (export) ID is zero.
    ZeroId,
    /// `encryption_code` is not `0x0201` or `0x0203`.
    UnknownEncryption(u16),
    /// A required capability is listed (none is known).
    UnknownCapability(u16),
    /// The TLVs are not strictly ascending, a value overruns, a known TLV's value is malformed or sits on the wrong
    /// kind, or `backup_dek_envelope` disagrees with the encryption bit.
    BadExt,
    /// A TLV of the confidential range, which this baseline build neither writes nor reads.
    ConfidentialTlv(u16),
    /// A TLV type this build does not know.
    UnknownTlv(u16),
    /// `header_crc32c` does not match the header.
    HeaderCrc,
    /// `object_sha256` does not match the stored bytes.
    ObjectDigest,
    /// The object would exceed a length its fields can state.
    TooLarge,
    /// A manifest (seal) body that is not the one canonical protobuf form of a manifest (an acceptance), or that names
    /// another sequence, tenant, namespace or repository than the header: nothing is signed or verified over it.
    BodyMismatch,
}

impl core::fmt::Display for ContainerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "NXBK container refused: {self:?}")
    }
}

impl std::error::Error for ContainerError {}

// SEAM-24 INV-BAK-09: the code, the encryption bit and the DEK envelope agree, and nothing unknown reads as none
fn check_header(h: &ContainerHeader) -> Result<(), ContainerError> {
    if h.flags & !(FLAG_BODY_ENCRYPTED | FLAG_SIGNED_TRAILER) != 0 {
        return Err(ContainerError::BadFlags(h.flags));
    }
    // SEAM-24 INV-BAK-09: a manifest (and a seal) is never accepted unsigned (§3.11)
    // SEAM-24 INV-BAK-20: (S4.18 T5-1) and an export manifest (kind 12) never either: an import verifies it first
    if matches!(
        h.kind,
        ObjectKind::Manifest | ObjectKind::Seal | ObjectKind::ExportManifest
    ) && h.flags & FLAG_SIGNED_TRAILER == 0
    {
        return Err(ContainerError::TrailerRequired);
    }
    let encrypted = match h.encryption_code {
        ENCRYPTION_NONE => false,
        ENCRYPTION_AES_256_GCM_SEG_V1 => true,
        other => return Err(ContainerError::UnknownEncryption(other)),
    };
    if (h.flags & FLAG_BODY_ENCRYPTED != 0) != encrypted {
        return Err(ContainerError::BadFlags(h.flags));
    }
    if let Some(&cap) = h.required_caps.first() {
        return Err(ContainerError::UnknownCapability(cap));
    }
    let mut prev: Option<u16> = None;
    let mut envelope = false;
    for t in &h.ext {
        if prev.is_some_and(|p| p >= t.ty) {
            return Err(ContainerError::BadExt);
        }
        prev = Some(t.ty);
        if u16::try_from(t.value.len()).is_err() {
            return Err(ContainerError::BadExt);
        }
        match t.ty {
            TLV_BACKUP_DEK_ENVELOPE => envelope = true,
            TLV_PART_MODE => {
                if h.kind != ObjectKind::SnapshotPart || !matches!(t.value.as_slice(), [1] | [2]) {
                    return Err(ContainerError::BadExt);
                }
            }
            ty if TLV_CONFIDENTIAL.contains(&ty) => {
                return Err(ContainerError::ConfidentialTlv(ty));
            }
            ty => return Err(ContainerError::UnknownTlv(ty)),
        }
    }
    if envelope != encrypted {
        return Err(ContainerError::BadExt);
    }
    Ok(())
}

/// Encodes `c` into its one byte form: the header with its CRC32C, the body, then the SHA-256 (`sha256`) of both.
///
/// # Errors
/// Any [`ContainerError`] the decoder would raise on the result (the writer refuses what a reader refuses), or
/// `TooLarge` when the header passes 4,096 bytes.
pub fn encode(
    c: &Container,
    sha256: &dyn Fn(&[u8]) -> [u8; 32],
) -> Result<Vec<u8>, ContainerError> {
    let mut out = header_bytes(&c.header)?;
    let signed = c.header.flags & FLAG_SIGNED_TRAILER != 0;
    if signed != c.trailer.is_some() {
        return Err(ContainerError::TrailerRequired);
    }
    out.extend_from_slice(&c.body);
    if let Some(t) = &c.trailer {
        check_trailer(t.alg, t.signature.len())?;
        out.extend_from_slice(&t.alg.to_be_bytes());
        out.extend_from_slice(&t.signer_spki_sha256);
        let len = u16::try_from(t.signature.len()).map_err(|_| ContainerError::BadTrailer)?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&t.signature);
        let total = u32::try_from(TRAILER_FIXED + t.signature.len())
            .map_err(|_| ContainerError::BadTrailer)?;
        out.extend_from_slice(&total.to_be_bytes());
    }
    let digest = sha256(&out);
    out.extend_from_slice(&digest);
    Ok(out)
}

/// What a signed trailer's signature covers (module doc):
/// - kind 2: [`crate::manifest::manifest_signing_input`] of the commitment of the body's manifest (SHA-256 by `sha256`
///   of its bytes without the advisory fields, [`crate::manifest::strip`]), the manifest digest the acceptance carries;
/// - kind 8: [`crate::manifest::seal_signing_input`] of the body's acceptance;
/// - kind 12 (S4.18 T5-1): [`crate::export::manifest_signing_input`] of the SHA-256 of the body, which must be the one
///   canonical form of an export manifest naming the header's tenant, namespace and export;
/// - any other kind: [`SIGNING_CONTEXT`] ‖ the header bytes `encode` writes for `h` (its CRC included) ‖ `body`.
///
/// The same bytes on the signer and on the verifier, because the header and the bodies have one encoding.
///
/// # Errors
/// As [`encode`] for the header; `BodyMismatch` for a kind-2 or kind-8 body that is not canonical or does not name the
/// header's sequence (and, kind 2, its tenant, namespace and repository).
pub fn signing_input(
    h: &ContainerHeader,
    body: &[u8],
    sha256: &dyn Fn(&[u8]) -> [u8; 32],
) -> Result<Vec<u8>, ContainerError> {
    use prost::Message as _;
    let header = header_bytes(h)?;
    match h.kind {
        // SEAM-24 INV-BAK-09: (nv-stx7's SEAM-13 ruling) the leaf signs only the domain-tagged inputs, so a manifest
        // signature never verifies as a seal or as another kind's trailer, nor the reverse
        ObjectKind::Manifest => {
            let m =
                crate::wire::Manifest::decode(body).map_err(|_| ContainerError::BodyMismatch)?;
            // SEAM-24 INV-BAK-07: the header is not signed itself; the signed body names the same scope and sequence
            if m.encode_to_vec() != body
                || m.tenant.as_slice() != h.tenant.as_bytes().as_slice()
                || m.namespace.as_slice() != h.namespace.as_bytes().as_slice()
                || m.repository.as_slice() != h.subject.as_bytes().as_slice()
                || m.seq != h.checkpoint_seq
            {
                return Err(ContainerError::BodyMismatch);
            }
            let commitment = crate::manifest::commitment(&crate::manifest::strip(&m), sha256);
            return Ok(crate::manifest::manifest_signing_input(&commitment));
        }
        ObjectKind::Seal => {
            let a =
                crate::wire::Acceptance::decode(body).map_err(|_| ContainerError::BodyMismatch)?;
            if a.encode_to_vec() != body || a.seq != h.checkpoint_seq {
                return Err(ContainerError::BodyMismatch);
            }
            return Ok(crate::manifest::seal_signing_input(&a));
        }
        // SEAM-24 INV-BAK-20: (S4.18 T5-1; the SEAM-24 owner's ruling Q5) an export manifest is signed only over its own
        // tag, distinct from the backup manifest's and the seal's, so no signature verifies as another's
        ObjectKind::ExportManifest => {
            let m = crate::export::ExportManifest::decode(body)
                .map_err(|_| ContainerError::BodyMismatch)?;
            if m.encode_to_vec() != body
                || m.tenant.as_slice() != h.tenant.as_bytes().as_slice()
                || m.namespace.as_slice() != h.namespace.as_bytes().as_slice()
                || m.export_id.as_slice() != h.subject.as_bytes().as_slice()
            {
                return Err(ContainerError::BodyMismatch);
            }
            return Ok(crate::export::manifest_signing_input(&sha256(body)));
        }
        _ => {}
    }
    let mut out = Vec::with_capacity(SIGNING_CONTEXT.len() + header.len() + body.len());
    out.extend_from_slice(SIGNING_CONTEXT);
    out.extend_from_slice(&header);
    out.extend_from_slice(body);
    Ok(out)
}

fn check_trailer(alg: u16, sig_len: usize) -> Result<(), ContainerError> {
    if alg != SIG_ALG_ECDSA_P256_SHA256 {
        return Err(ContainerError::UnknownSignatureAlg(alg));
    }
    if sig_len == 0 || sig_len > SIGNATURE_MAX {
        return Err(ContainerError::BadTrailer);
    }
    Ok(())
}

/// The header bytes of `h`, its CRC32C last, after every header rule.
fn header_bytes(h: &ContainerHeader) -> Result<Vec<u8>, ContainerError> {
    check_header(h)?;
    let ext_len: usize = h.ext.iter().map(|t| 4 + t.value.len()).sum();
    let header_len = FIXED + 2 * h.required_caps.len() + 4 + ext_len + 4;
    if header_len > HEADER_LEN_MAX {
        return Err(ContainerError::TooLarge);
    }
    let (Ok(hl), Ok(caps), Ok(el)) = (
        u16::try_from(header_len),
        u16::try_from(h.required_caps.len()),
        u32::try_from(ext_len),
    ) else {
        return Err(ContainerError::TooLarge);
    };
    let mut out = Vec::with_capacity(header_len);
    out.extend_from_slice(&NXBK_MAGIC);
    out.push(h.kind as u8);
    out.push(FORMAT_MAJOR);
    out.extend_from_slice(&FORMAT_MINOR.to_be_bytes());
    out.extend_from_slice(&hl.to_be_bytes());
    out.extend_from_slice(&h.flags.to_be_bytes());
    out.extend_from_slice(h.tenant.as_bytes());
    out.extend_from_slice(h.namespace.as_bytes());
    out.extend_from_slice(h.subject.as_bytes());
    out.extend_from_slice(&h.checkpoint_seq.to_be_bytes());
    out.extend_from_slice(&h.encryption_code.to_be_bytes());
    out.extend_from_slice(&caps.to_be_bytes());
    for cap in &h.required_caps {
        out.extend_from_slice(&cap.to_be_bytes());
    }
    out.extend_from_slice(&el.to_be_bytes());
    for t in &h.ext {
        out.extend_from_slice(&t.ty.to_be_bytes());
        let len = u16::try_from(t.value.len()).map_err(|_| ContainerError::BadExt)?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&t.value);
    }
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_be_bytes());
    Ok(out)
}

fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

/// Decodes and verifies one stored object: the trailer digest (`sha256`) over every preceding byte, then the header's
/// CRC32C, then every field rule of the module doc.
///
/// # Errors
/// The first rule the bytes break, as a [`ContainerError`]; a corrupted object is `ObjectDigest` or `HeaderCrc`.
pub fn decode(
    bytes: &[u8],
    sha256: &dyn Fn(&[u8]) -> [u8; 32],
) -> Result<Container, ContainerError> {
    if bytes.len() < HEADER_LEN_MIN + 32 {
        return Err(ContainerError::Truncated);
    }
    // SEAM-24 INV-BAK-22: the stored bytes are exactly what was written, or nothing is read from them
    let (stored, trailer) = bytes.split_at(bytes.len() - 32);
    if sha256(stored) != trailer {
        return Err(ContainerError::ObjectDigest);
    }
    if stored[..4] != NXBK_MAGIC {
        return Err(ContainerError::BadMagic);
    }
    let kind = ObjectKind::from_u8(stored[4]).ok_or(ContainerError::UnknownKind(stored[4]))?;
    let (major, minor) = (stored[5], be16(stored, 6));
    if major != FORMAT_MAJOR || minor != FORMAT_MINOR {
        return Err(ContainerError::UnsupportedFormat { major, minor });
    }
    let header_len = usize::from(be16(stored, 8));
    if !(HEADER_LEN_MIN..=HEADER_LEN_MAX).contains(&header_len) {
        return Err(ContainerError::BadHeaderLen(header_len));
    }
    if stored.len() < header_len {
        return Err(ContainerError::Truncated);
    }
    let header = &stored[..header_len];
    let crc_at = header_len - 4;
    let crc = u32::from_be_bytes([
        header[crc_at],
        header[crc_at + 1],
        header[crc_at + 2],
        header[crc_at + 3],
    ]);
    if crc32c(&header[..crc_at]) != crc {
        return Err(ContainerError::HeaderCrc);
    }
    let flags = be16(header, 10);
    let id = |at: usize| -> [u8; 16] {
        let mut b = [0u8; 16];
        b.copy_from_slice(&header[at..at + 16]);
        b
    };
    // SEAM-24 INV-BAK-27: one tenant and one namespace, never zero
    let tenant = TenantId::from_bytes(id(12)).map_err(|_| ContainerError::ZeroId)?;
    let namespace = NamespaceId::from_bytes(id(28)).map_err(|_| ContainerError::ZeroId)?;
    let subject = Id128::from_bytes(id(44)).map_err(|_| ContainerError::ZeroId)?;
    let checkpoint_seq = u64::from_be_bytes(
        header[60..68]
            .try_into()
            .map_err(|_| ContainerError::Truncated)?,
    );
    let encryption_code = be16(header, 68);
    let caps = usize::from(be16(header, 70));
    let mut at = FIXED;
    if at + 2 * caps + 4 > crc_at {
        return Err(ContainerError::BadHeaderLen(header_len));
    }
    let required_caps: Vec<u16> = (0..caps).map(|i| be16(header, at + 2 * i)).collect();
    at += 2 * caps;
    let ext_len = usize::try_from(u32::from_be_bytes(
        header[at..at + 4]
            .try_into()
            .map_err(|_| ContainerError::Truncated)?,
    ))
    .map_err(|_| ContainerError::BadHeaderLen(header_len))?;
    at += 4;
    // one encoding: the TLVs end exactly at the CRC, with no padding
    if at.checked_add(ext_len) != Some(crc_at) {
        return Err(ContainerError::BadHeaderLen(header_len));
    }
    let mut ext = Vec::new();
    while at < crc_at {
        if at + 4 > crc_at {
            return Err(ContainerError::BadExt);
        }
        let ty = be16(header, at);
        let len = usize::from(be16(header, at + 2));
        at += 4;
        if at + len > crc_at {
            return Err(ContainerError::BadExt);
        }
        ext.push(Tlv {
            ty,
            value: header[at..at + len].to_vec(),
        });
        at += len;
    }
    let h = ContainerHeader {
        kind,
        flags,
        tenant,
        namespace,
        subject,
        checkpoint_seq,
        encryption_code,
        required_caps,
        ext,
    };
    check_header(&h)?;
    let rest = &stored[header_len..];
    if h.flags & FLAG_SIGNED_TRAILER == 0 {
        return Ok(Container {
            header: h,
            body: rest.to_vec(),
            trailer: None,
        });
    }
    // the trailer, found from its own length at the end of the stored bytes
    if rest.len() < TRAILER_FIXED {
        return Err(ContainerError::BadTrailer);
    }
    let tail = rest.len() - 4;
    let trailer_len = usize::try_from(u32::from_be_bytes([
        rest[tail],
        rest[tail + 1],
        rest[tail + 2],
        rest[tail + 3],
    ]))
    .map_err(|_| ContainerError::BadTrailer)?;
    if !(TRAILER_FIXED..=TRAILER_FIXED + SIGNATURE_MAX).contains(&trailer_len)
        || trailer_len > rest.len()
    {
        return Err(ContainerError::BadTrailer);
    }
    let (body, t) = rest.split_at(rest.len() - trailer_len);
    let alg = be16(t, 0);
    let mut signer_spki_sha256 = [0u8; 32];
    signer_spki_sha256.copy_from_slice(&t[2..34]);
    let sig_len = usize::from(be16(t, 34));
    if TRAILER_FIXED + sig_len != trailer_len {
        return Err(ContainerError::BadTrailer);
    }
    check_trailer(alg, sig_len)?;
    Ok(Container {
        header: h,
        body: body.to_vec(),
        trailer: Some(SignedTrailer {
            alg,
            signer_spki_sha256,
            signature: t[36..36 + sig_len].to_vec(),
        }),
    })
}

/// Why a Merkle root was not computed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MerkleError {
    /// The leaves are not strictly ascending (§3.10.3 builds over the sorted list; a duplicate is not a list of
    /// distinct entries).
    NotSorted,
}

/// The §3.10.3 Merkle root over `leaves`, which must be strictly ascending: leaf = `SHA-256(0x00 ‖ entry)`, node =
/// `SHA-256(0x01 ‖ left ‖ right)`, an odd node promoted to the next level unchanged, and the empty root
/// `SHA-256("NXBK-empty")`.
///
/// # Errors
/// `NotSorted` when the leaves are not strictly ascending.
pub fn merkle_root(
    leaves: &[&[u8]],
    sha256: &dyn Fn(&[u8]) -> [u8; 32],
) -> Result<[u8; 32], MerkleError> {
    if leaves.windows(2).any(|w| w[0] >= w[1]) {
        return Err(MerkleError::NotSorted);
    }
    let level: Vec<[u8; 32]> = leaves.iter().map(|e| leaf_hash(e, sha256)).collect();
    Ok(merkle_root_of_leaf_hashes(&level, sha256))
}

/// The §3.10.3 leaf hash of one entry: `SHA-256(0x00 ‖ entry)`.
#[must_use]
pub fn leaf_hash(entry: &[u8], sha256: &dyn Fn(&[u8]) -> [u8; 32]) -> [u8; 32] {
    let mut pre = Vec::with_capacity(1 + entry.len());
    pre.push(0x00);
    pre.extend_from_slice(entry);
    sha256(&pre)
}

/// The §3.10.3 tree over leaf hashes already in their entries' order ([`leaf_hash`]); the empty root for none. The
/// caller checks the entries' order ([`merkle_root`] does).
#[must_use]
pub fn merkle_root_of_leaf_hashes(
    leaves: &[[u8; 32]],
    sha256: &dyn Fn(&[u8]) -> [u8; 32],
) -> [u8; 32] {
    if leaves.is_empty() {
        return sha256(MERKLE_EMPTY_PREIMAGE);
    }
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|pair| match pair {
                [l, r] => {
                    let mut pre = [0u8; 65];
                    pre[0] = 0x01;
                    pre[1..33].copy_from_slice(l);
                    pre[33..].copy_from_slice(r);
                    sha256(&pre)
                }
                [odd] => *odd,
                _ => unreachable!("chunks(2) yields one or two"),
            })
            .collect();
    }
    level[0]
}

#[cfg(test)]
#[path = "container_tests.rs"]
mod tests;
