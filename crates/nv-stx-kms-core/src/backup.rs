//! `KmsBackupBundle v1` (SEAM-22 §3.21 [PROPOSED]): the bundle's format, its one encoder and its verification.
//!
//! Byte layout: `schemas/records/kms/backup-bundle.v1.md` (header ‖ escrow block ‖ infrastructure section ‖ namespace
//! sections ‖ signature block). Two writers call [`seal_section`] and [`assemble_bundle`] here, with the section
//! plaintexts of the one layout-1 codec ([`layout`]): the product export from the state store ([`export`],
//! `nv-stx-kms backup export`, S4.14 slice 2) and the WP-M0-16 feasibility tool (`examples/kms-feasibility.rs`,
//! `export`, from its own persisted state). `nv-stx-kms backup verify` and the tool's `verify-bundle` call
//! [`verify_bundle`]; [`open_section`] is the inverse of [`seal_section`] for the restore path.
//!
//! - Each wrapped section has its own single-use section key `BK`, wrapped under ARR with its
//!   [`BackupSectionContext`] (NXK1 0x0501; ARR's second permitted use, INV-KMS-41) and used once for AES-256-GCM with
//!   the context as AAD.
//! - [`verify_bundle`] needs the bundle and the pinned AuSK public key only (method F35, off card): no share, no ARR,
//!   no live KMS, S3, TiKV or console (SEAM-22 §3.21; INV-KMS-12). Opening a section needs ARR, so k officer shares;
//!   that is the restore path, not this module's verification.

use std::cmp::Ordering;
use std::fmt;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::SecureRandom;
use aws_lc_rs::signature::{ECDSA_P384_SHA384_ASN1, UnparsedPublicKey};
use nv_stx_kms_proto::registry::SigAlg;
use nv_stx_locks::TimeQuality;
use nv_stx_types::canon::{Reader, Writer};

use zeroize::Zeroizing;

use crate::hierarchy::{
    BackupSectionContext, Id16, KEY_LEN, NxkContext, kwp_ctx_v1_unwrap, kwp_ctx_v1_wrap,
};
use crate::seal::manifest::{
    P384_SEC1_LEN, PinnedKey, RecordSignature, ReleaseFloor, UnsealManifest, WRAPPED_LEN,
};

pub mod export;
pub mod layout;
pub mod restore;

/// File magic.
pub const BUNDLE_MAGIC: [u8; 8] = *b"NVKMSBK1";
/// The one format version this release reads and writes.
pub const BUNDLE_FORMAT_VERSION: u16 = 1;
/// Domain separation of the bundle signature from every other AuSK signature.
pub const BUNDLE_SIGNING_PREFIX: &[u8] = b"nvstx-kms-backup-bundle-v1";
/// Largest bundle a reader accepts (16 MiB).
pub const BUNDLE_MAX: u64 = 16 << 20;
/// Section kind: the escrow block (the `UnsealManifest` bytes).
pub const SECTION_ESCROW: u16 = 0x0001;
/// Section kind: the infrastructure section.
pub const SECTION_INFRA: u16 = 0x0002;
/// Section kind: one namespace section.
pub const SECTION_NAMESPACE: u16 = 0x0003;
/// Section scope: authority (the `EscrowScope` code).
pub const SCOPE_AUTHORITY: u16 = 0x0001;
/// Section scope: one namespace (the `EscrowScope` code).
pub const SCOPE_NAMESPACE: u16 = 0x0002;
/// One section-table entry: kind ‖ scope ‖ tenant ‖ namespace ‖ offset ‖ len ‖ sha256.
pub const TABLE_ENTRY_LEN: usize = 2 + 2 + 16 + 16 + 8 + 8 + 32;
/// Escrow block, infrastructure section and up to 1,023 namespace sections.
pub const MAX_SECTIONS: u16 = 1025;
/// Layout version of the section plaintexts this release writes (`backup-bundle.v1.md` §4.1, §4.2).
pub const SECTION_LAYOUT_V1: u16 = 1;
/// Layout 2 (S4.14 slice 4): layout 1's body followed by the store records (`backup-bundle.v1.md` §4.3), which the
/// product export writes and a restore re-seals, so no version is lost.
pub const SECTION_LAYOUT_V2: u16 = 2;
/// AES-256-GCM nonce length of a wrapped section.
pub const GCM_NONCE_LEN: usize = 12;
/// AES-256-GCM tag length of a wrapped section.
pub const GCM_TAG_LEN: usize = 16;
/// At most one signature per algorithm: `ecdsa-p384-sha384` (M1) and `ml-dsa-65` (M2).
pub const MAX_BUNDLE_SIGNATURES: u32 = 2;

/// One section-table entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionEntry {
    /// [`SECTION_ESCROW`], [`SECTION_INFRA`] or [`SECTION_NAMESPACE`].
    pub kind: u16,
    /// [`SCOPE_AUTHORITY`] or [`SCOPE_NAMESPACE`].
    pub scope: u16,
    /// Zero for authority scope.
    pub tenant: Id16,
    /// Zero for authority scope.
    pub namespace: Id16,
    /// Absolute offset of the section.
    pub offset: u64,
    /// Length of the section.
    pub len: u64,
    /// SHA-256 of the section as stored (ciphertext for wrapped sections).
    pub sha256: [u8; 32],
}

/// The bundle header (plaintext, signed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleHeader {
    /// `KeyAuthorityId`.
    pub authority_id: Id16,
    /// `AuthorityEpoch`.
    pub epoch: u32,
    /// `KmsBackupId`, random per bundle.
    pub backup_id: Id16,
    /// Consensus term of the snapshot; `0` = no replicated log.
    pub snapshot_term: u64,
    /// Consensus index of the snapshot; `0` with `snapshot_term = 0`.
    pub snapshot_index: u64,
    /// SEAM-06 `UnixMillis`.
    pub created_at: i64,
    /// SEAM-06 `TimeQuality` code.
    pub time_quality: u8,
    /// `RecoveryGeneration` of the ARR every section key is wrapped under.
    pub recovery_generation: u64,
    /// `SekGeneration` current at export.
    pub sek_generation: u32,
    /// The `ReleaseFloor` of the escrow block's manifest.
    pub min_software: ReleaseFloor,
    /// last `AuditIndex`, last sealed `batch_seq`, its `batch_digest`.
    pub audit_anchor: Option<(u64, u64, [u8; 32])>,
    /// Absolute offset of the signature block.
    pub signatures_offset: u64,
    /// The section table, in file order.
    pub sections: Vec<SectionEntry>,
}

/// The display name of a section kind.
#[must_use]
pub fn section_name(kind: u16) -> &'static str {
    match kind {
        SECTION_ESCROW => "escrow",
        SECTION_INFRA => "infrastructure",
        SECTION_NAMESPACE => "namespace",
        _ => "unknown",
    }
}

/// Why a bundle was refused: a stable, machine-readable class ([`RefusalKind::as_str`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RefusalKind {
    /// Larger than [`BUNDLE_MAX`].
    TooLarge,
    /// The magic is not `NVKMSBK1`.
    BadMagic,
    /// A `format_version` other than [`BUNDLE_FORMAT_VERSION`] (INV-KMS-34).
    UnknownFormatVersion,
    /// The header or the signature block ends early.
    Truncated,
    /// A header field breaks its rule (zero ID or generation, unknown time quality, artifact name, anchor tag).
    HeaderField,
    /// The section table breaks its rules (count, kind, scope, scope IDs, length, order).
    SectionTable,
    /// The sections do not tile the file from the header to the signature block.
    Layout,
    /// A section or the signature block lies outside the file.
    OutsideFile,
    /// A section does not match its SHA-256.
    SectionDigest,
    /// The signature block breaks its rules (count, algorithm, order).
    SignatureBlock,
    /// Bytes after the signature block.
    TrailingBytes,
    /// An algorithm this release cannot verify (`ml-dsa-65` before M2): fails closed.
    UnsupportedSignature,
    /// The pinned AuSK key is not a SEC1 P-384 point.
    BadPublicKey,
    /// The AuSK signature over the bundle does not verify against the pinned key.
    BadSignature,
    /// The escrow block is not a valid manifest of the header's authority and recovery generation.
    EscrowBlock,
    /// The escrow block's own signature does not verify under the pinned key.
    EscrowSignature,
    /// A wrapped section does not open under the given ARR and its section context ([`open_section`]).
    SectionOpen,
    /// An opened section plaintext is not a valid layout-1 plaintext ([`layout`]).
    SectionLayout,
    /// The header's `min_software` is below the release floor the bundle itself carries (the escrow block's
    /// manifest), or names another artifact (SEAM-22 INV-KMS-29): a restore must never admit older software.
    MinSoftwareBelowFloor,
}

impl RefusalKind {
    /// The kind as printed in `verdict=REFUSED reason=<kind>`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TooLarge => "too-large",
            Self::BadMagic => "bad-magic",
            Self::UnknownFormatVersion => "unknown-format-version",
            Self::Truncated => "truncated",
            Self::HeaderField => "header-field",
            Self::SectionTable => "section-table",
            Self::Layout => "layout",
            Self::OutsideFile => "outside-file",
            Self::SectionDigest => "section-digest",
            Self::SignatureBlock => "signature-block",
            Self::TrailingBytes => "trailing-bytes",
            Self::UnsupportedSignature => "unsupported-signature",
            Self::BadPublicKey => "bad-public-key",
            Self::BadSignature => "bad-signature",
            Self::EscrowBlock => "escrow-block",
            Self::EscrowSignature => "escrow-signature",
            Self::SectionOpen => "section-open",
            Self::SectionLayout => "section-layout",
            Self::MinSoftwareBelowFloor => "min-software-below-floor",
        }
    }
}

impl fmt::Display for RefusalKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A refused bundle: its kind and a human-readable detail (no secret: a bundle holds none in the clear).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleRefusal {
    kind: RefusalKind,
    detail: String,
}

impl BundleRefusal {
    fn new(kind: RefusalKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }

    /// The class.
    #[must_use]
    pub fn kind(&self) -> RefusalKind {
        self.kind
    }

    /// The detail.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

impl fmt::Display for BundleRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for BundleRefusal {}

/// Why a bundle or one of its parts could not be encoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleEncodeError(String);

impl BundleEncodeError {
    /// An encoding failure with this detail (also for a signer closure of [`assemble_bundle`]).
    pub fn new(detail: impl Into<String>) -> Self {
        Self(detail.into())
    }
}

impl fmt::Display for BundleEncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BundleEncodeError {}

fn enc(detail: &str) -> BundleEncodeError {
    BundleEncodeError::new(detail)
}

impl BundleHeader {
    /// The header bytes, section table included.
    ///
    /// # Errors
    /// The `min_software` name is longer than 255 bytes, or there are more than 65,535 sections.
    pub fn encode(&self) -> Result<Vec<u8>, BundleEncodeError> {
        let mut w = Writer::new();
        w.raw(&BUNDLE_MAGIC);
        w.u16(BUNDLE_FORMAT_VERSION);
        w.raw(&self.authority_id.0);
        w.u32(self.epoch);
        w.raw(&self.backup_id.0);
        w.u64(self.snapshot_term);
        w.u64(self.snapshot_index);
        w.i64(self.created_at);
        w.u8(self.time_quality);
        w.u64(self.recovery_generation);
        w.u32(self.sek_generation);
        w.name8(self.min_software.artifact_name.as_bytes())
            .map_err(|_| enc("min_software artifact name too long"))?;
        w.u32(self.min_software.security_version);
        match &self.audit_anchor {
            None => w.u8(0),
            Some((index, seq, digest)) => {
                w.u8(1);
                w.u64(*index);
                w.u64(*seq);
                w.raw(digest);
            }
        }
        w.u64(self.signatures_offset);
        w.u16(u16::try_from(self.sections.len()).map_err(|_| enc("too many sections"))?);
        for e in &self.sections {
            w.u16(e.kind);
            w.u16(e.scope);
            w.raw(&e.tenant.0);
            w.raw(&e.namespace.0);
            w.u64(e.offset);
            w.u64(e.len);
            w.raw(&e.sha256);
        }
        Ok(w.into_bytes())
    }

    /// Strict decode of the header at the start of `bytes`; returns it and its length.
    ///
    /// # Errors
    /// The first rule of `backup-bundle.v1.md` §2 the header breaks, with its [`RefusalKind`].
    pub fn decode(bytes: &[u8]) -> Result<(BundleHeader, usize), BundleRefusal> {
        use RefusalKind::{BadMagic, HeaderField, SectionTable, Truncated, UnknownFormatVersion};
        let bad =
            |kind, what: &str| BundleRefusal::new(kind, format!("bundle header refused: {what}"));
        let cbe = |_| bad(Truncated, "truncated or malformed");
        let mut r = Reader::new(bytes);
        if r.array::<8>().map_err(cbe)? != BUNDLE_MAGIC {
            return Err(bad(BadMagic, "magic is not NVKMSBK1"));
        }
        // SEAM-22 INV-KMS-34: an unknown format version is refused before any field is read.
        let version = r.u16().map_err(cbe)?;
        if version != BUNDLE_FORMAT_VERSION {
            return Err(bad(
                UnknownFormatVersion,
                &format!("format_version {version}"),
            ));
        }
        let authority_id = Id16(r.array().map_err(cbe)?);
        let epoch = r.u32().map_err(cbe)?;
        let backup_id = Id16(r.array().map_err(cbe)?);
        if authority_id == Id16::ZERO || backup_id == Id16::ZERO {
            return Err(bad(HeaderField, "zero authority_id or backup_id"));
        }
        let snapshot_term = r.u64().map_err(cbe)?;
        let snapshot_index = r.u64().map_err(cbe)?;
        let created_at = r.i64().map_err(cbe)?;
        let time_quality = r.u8().map_err(cbe)?;
        if TimeQuality::from_code(time_quality).is_none() {
            return Err(bad(HeaderField, "unknown time_quality"));
        }
        let recovery_generation = r.u64().map_err(cbe)?;
        let sek_generation = r.u32().map_err(cbe)?;
        if recovery_generation == 0 || sek_generation == 0 {
            return Err(bad(HeaderField, "zero recovery or SEK generation"));
        }
        let name = r.name8().map_err(cbe)?;
        let artifact_name = String::from_utf8(name.to_vec())
            .ok()
            .filter(|n| {
                !n.is_empty()
                    && n.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
            .ok_or_else(|| bad(HeaderField, "min_software artifact name"))?;
        let min_software = ReleaseFloor {
            artifact_name,
            security_version: r.u32().map_err(cbe)?,
        };
        let audit_anchor = match r.u8().map_err(cbe)? {
            0 => None,
            1 => Some((
                r.u64().map_err(cbe)?,
                r.u64().map_err(cbe)?,
                r.array().map_err(cbe)?,
            )),
            _ => return Err(bad(HeaderField, "audit_anchor tag")),
        };
        let signatures_offset = r.u64().map_err(cbe)?;
        let count = r.u16().map_err(cbe)?;
        if !(2..=MAX_SECTIONS).contains(&count)
            || usize::from(count).saturating_mul(TABLE_ENTRY_LEN) > r.remaining()
        {
            return Err(bad(SectionTable, "section_count"));
        }
        let mut sections = Vec::with_capacity(usize::from(count));
        for i in 0..count {
            let e = SectionEntry {
                kind: r.u16().map_err(cbe)?,
                scope: r.u16().map_err(cbe)?,
                tenant: Id16(r.array().map_err(cbe)?),
                namespace: Id16(r.array().map_err(cbe)?),
                offset: r.u64().map_err(cbe)?,
                len: r.u64().map_err(cbe)?,
                sha256: r.array().map_err(cbe)?,
            };
            // Entry 1 is the escrow block, entry 2 the infrastructure section, the rest namespace sections; an
            // unknown kind is refused (INV-KMS-34).
            let (kind, scope) = match i {
                0 => (SECTION_ESCROW, SCOPE_AUTHORITY),
                1 => (SECTION_INFRA, SCOPE_AUTHORITY),
                _ => (SECTION_NAMESPACE, SCOPE_NAMESPACE),
            };
            if e.kind != kind || e.scope != scope {
                return Err(bad(
                    SectionTable,
                    &format!("section {} kind or scope", i + 1),
                ));
            }
            let zero = e.tenant == Id16::ZERO && e.namespace == Id16::ZERO;
            let named = e.tenant != Id16::ZERO && e.namespace != Id16::ZERO;
            if (scope == SCOPE_AUTHORITY && !zero) || (scope == SCOPE_NAMESPACE && !named) {
                return Err(bad(SectionTable, &format!("section {} scope IDs", i + 1)));
            }
            // A wrapped section holds at least the wrapped key, the nonce and the tag.
            let min = if kind == SECTION_ESCROW {
                1
            } else {
                WRAPPED_LEN + GCM_NONCE_LEN + GCM_TAG_LEN
            };
            if e.len < min as u64 {
                return Err(bad(
                    SectionTable,
                    &format!("section {} is too short", i + 1),
                ));
            }
            let prev_ns = sections
                .last()
                .filter(|p: &&SectionEntry| p.scope == SCOPE_NAMESPACE);
            if prev_ns.is_some_and(|p| (p.tenant.0, p.namespace.0) >= (e.tenant.0, e.namespace.0)) {
                return Err(bad(
                    SectionTable,
                    "namespace sections are not strictly ascending",
                ));
            }
            sections.push(e);
        }
        let len = bytes.len().saturating_sub(r.remaining());
        Ok((
            BundleHeader {
                authority_id,
                epoch,
                backup_id,
                snapshot_term,
                snapshot_index,
                created_at,
                time_quality,
                recovery_generation,
                sek_generation,
                min_software,
                audit_anchor,
                signatures_offset,
                sections,
            },
            len,
        ))
    }

    /// The `BackupSectionContext` of one wrapped section.
    #[must_use]
    pub fn section_context(&self, e: &SectionEntry) -> BackupSectionContext {
        BackupSectionContext {
            authority_id: self.authority_id,
            backup_id: self.backup_id,
            section_kind: e.kind,
            tenant_id: e.tenant,
            namespace_id: e.namespace,
            recovery_generation: self.recovery_generation,
        }
    }
}

/// `"nvstx-kms-backup-bundle-v1"` ‖ header ‖ the section digests in table order.
#[must_use]
pub fn bundle_signing_input(header_bytes: &[u8], sections: &[SectionEntry]) -> Vec<u8> {
    let mut v = Vec::with_capacity(
        BUNDLE_SIGNING_PREFIX
            .len()
            .saturating_add(header_bytes.len())
            .saturating_add(sections.len().saturating_mul(32)),
    );
    v.extend_from_slice(BUNDLE_SIGNING_PREFIX);
    v.extend_from_slice(header_bytes);
    for e in sections {
        v.extend_from_slice(&e.sha256);
    }
    v
}

/// The signature block: count ‖ count × (`sig_alg` ‖ `signer_key_id` ‖ `bytes16` signature).
///
/// # Errors
/// More than `u32::MAX` entries or a signature longer than 65,535 bytes.
pub fn encode_signature_block(sigs: &[RecordSignature]) -> Result<Vec<u8>, BundleEncodeError> {
    let mut w = Writer::new();
    w.u32(u32::try_from(sigs.len()).map_err(|_| enc("too many signatures"))?);
    for s in sigs {
        w.u16(s.sig_alg.code());
        w.raw(&s.signer_key_id.0);
        w.bytes16(&s.signature)
            .map_err(|_| enc("signature too long"))?;
    }
    Ok(w.into_bytes())
}

/// Strict decode of the signature block, which must end the file: 1..=2 entries, strictly ascending by algorithm.
///
/// # Errors
/// [`RefusalKind::Truncated`], [`RefusalKind::SignatureBlock`] or [`RefusalKind::TrailingBytes`].
pub fn decode_signature_block(bytes: &[u8]) -> Result<Vec<RecordSignature>, BundleRefusal> {
    use RefusalKind::{SignatureBlock, TrailingBytes, Truncated};
    let bad = |kind, what: &str| {
        BundleRefusal::new(kind, format!("bundle signature block refused: {what}"))
    };
    let cbe = |_| bad(Truncated, "truncated or malformed");
    let mut r = Reader::new(bytes);
    let count = r.u32().map_err(cbe)?;
    if count == 0 {
        return Err(bad(SignatureBlock, "no signature"));
    }
    if count > MAX_BUNDLE_SIGNATURES {
        return Err(bad(SignatureBlock, "more than two signatures"));
    }
    let mut sigs: Vec<RecordSignature> = Vec::new();
    for _ in 0..count {
        let code = r.u16().map_err(cbe)?;
        let sig_alg = SigAlg::from_code(code)
            .map_err(|_| bad(SignatureBlock, &format!("unknown sig_alg {code:#06x}")))?;
        if sigs.last().is_some_and(|p| p.sig_alg.code() >= code) {
            return Err(bad(
                SignatureBlock,
                "entries are not strictly ascending by sig_alg",
            ));
        }
        sigs.push(RecordSignature {
            sig_alg,
            signer_key_id: Id16(r.array().map_err(cbe)?),
            signature: r.bytes16().map_err(cbe)?.to_vec(),
        });
    }
    r.finish()
        .map_err(|_| bad(TrailingBytes, "trailing bytes after the signatures"))?;
    Ok(sigs)
}

/// One wrapped section: `kms-kwp-ctx-v1(ARR, ctx, BK) ‖ nonce ‖ AES-256-GCM(BK, nonce, aad = ctx, plaintext)`.
///
/// `arr` and `bk` are borrowed from the caller's locked arena; `bk` must be fresh from the OS CSPRNG and used for
/// this one section only.
///
/// # Errors
/// The wrap, the random source or the cipher failed.
pub fn seal_section(
    arr: &[u8; KEY_LEN],
    bk: &[u8; KEY_LEN],
    ctx: &BackupSectionContext,
    plaintext: &[u8],
    rng: &dyn SecureRandom,
) -> Result<Vec<u8>, BundleEncodeError> {
    // SEAM-22 INV-KMS-41: ARR wraps only a backup section key here, bound to this bundle, section and scope.
    let wrapped = kwp_ctx_v1_wrap(arr, ctx, bk)
        .map_err(|e| BundleEncodeError::new(format!("section key wrap: {e:?}")))?;
    if wrapped.len() != WRAPPED_LEN {
        return Err(enc("wrapped section key is not 40 bytes"));
    }
    let mut nonce = [0u8; GCM_NONCE_LEN];
    rng.fill(&mut nonce)
        .map_err(|_| enc("system random failed"))?;
    let aad = ctx.encode();
    let mut body = plaintext.to_vec();
    // SEAM-15 OD-KEY-23: the AES-256-GCM key schedule lives in aws-lc's heap, outside the locked arena.
    let key =
        LessSafeKey::new(UnboundKey::new(&AES_256_GCM, bk).map_err(|_| enc("section cipher key"))?);
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(aad.as_slice()),
        &mut body,
    )
    .map_err(|_| enc("section encryption failed"))?;
    if body.len() != plaintext.len().saturating_add(GCM_TAG_LEN) {
        return Err(enc("section ciphertext has an unexpected length"));
    }
    let mut out = Vec::with_capacity(
        WRAPPED_LEN
            .saturating_add(GCM_NONCE_LEN)
            .saturating_add(body.len()),
    );
    out.extend_from_slice(&wrapped);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Opens one wrapped section, the inverse of [`seal_section`]: unwraps `BK` under ARR with `ctx` (the section's
/// [`BundleHeader::section_context`]) and decrypts the body with the same context as AAD. The restore path (bundle
/// restore and section import, both under k officer shares) and the export tests use it; [`verify_bundle`] never does.
///
/// `arr` is borrowed from the caller's locked arena; `BK` and the plaintext are zeroized on drop.
///
/// # Errors
/// [`RefusalKind::SectionOpen`] when the section is too short, `BK` does not unwrap under `arr` and `ctx`, or the
/// ciphertext does not authenticate. The refusal says which ARR or context was wrong in no detail.
pub fn open_section(
    arr: &[u8; KEY_LEN],
    ctx: &BackupSectionContext,
    section: &[u8],
) -> Result<Zeroizing<Vec<u8>>, BundleRefusal> {
    let refused = || {
        BundleRefusal::new(
            RefusalKind::SectionOpen,
            "the section does not open under this ARR and section context",
        )
    };
    let (wrapped, rest) = section.split_at_checked(WRAPPED_LEN).ok_or_else(refused)?;
    let (nonce, body) = rest.split_at_checked(GCM_NONCE_LEN).ok_or_else(refused)?;
    if body.len() < GCM_TAG_LEN {
        return Err(refused());
    }
    // SEAM-22 INV-KMS-41: ARR unwraps only a backup section key here, bound to this bundle, section and scope.
    let bk = kwp_ctx_v1_unwrap(arr, ctx, wrapped).map_err(|_| refused())?;
    if bk.len() != KEY_LEN {
        return Err(refused());
    }
    // SEAM-15 OD-KEY-23: the AES-256-GCM key schedule lives in aws-lc's heap, outside the locked arena.
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &bk).map_err(|_| refused())?);
    let nonce: [u8; GCM_NONCE_LEN] = nonce.try_into().map_err(|_| refused())?;
    let aad = ctx.encode();
    let mut plain = Zeroizing::new(body.to_vec());
    let n = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad.as_slice()),
            plain.as_mut_slice(),
        )
        .map_err(|_| refused())?
        .len();
    plain.truncate(n);
    Ok(plain)
}

/// Lays out and signs a bundle: fills every table entry's `offset`, `len` and `sha256` from `bodies` (table order:
/// the escrow block's manifest bytes, then each [`seal_section`] output), sets `signatures_offset`, encodes the
/// header, hands the signing input to `sign` and returns `header ‖ bodies ‖ signature block`.
///
/// `sign` returns the signature entries (M1: one `ecdsa-p384-sha384` entry by the AuSK); it is consumed, so a
/// signing key it owns is dropped right after signing.
///
/// # Errors
/// `bodies` does not match the table, an offset overflows, the header does not encode, or `sign` failed.
pub fn assemble_bundle(
    header: &mut BundleHeader,
    bodies: &[Vec<u8>],
    sign: impl FnOnce(&[u8]) -> Result<Vec<RecordSignature>, BundleEncodeError>,
) -> Result<Vec<u8>, BundleEncodeError> {
    if bodies.len() != header.sections.len() {
        return Err(enc("one body per section-table entry"));
    }
    let header_len = header.encode()?.len();
    let mut offset = u64::try_from(header_len).map_err(|_| enc("header too large"))?;
    for (e, body) in header.sections.iter_mut().zip(bodies) {
        e.offset = offset;
        e.len = u64::try_from(body.len()).map_err(|_| enc("section too large"))?;
        e.sha256.copy_from_slice(digest(&SHA256, body).as_ref());
        offset = offset
            .checked_add(e.len)
            .ok_or_else(|| enc("bundle offsets overflow"))?;
    }
    header.signatures_offset = offset;
    let header_bytes = header.encode()?;
    if header_bytes.len() != header_len {
        return Err(enc("header length moved while filling offsets"));
    }
    let input = bundle_signing_input(&header_bytes, &header.sections);
    let sig_block = encode_signature_block(&sign(&input)?)?;
    let mut bundle = header_bytes;
    for b in bodies {
        bundle.extend_from_slice(b);
    }
    bundle.extend_from_slice(&sig_block);
    Ok(bundle)
}

/// What a verified bundle holds: its header, the AuSK `key_id` that signed it and the escrow block's manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBundle {
    /// The decoded header (the section table carries each section's offset, length and digest).
    pub header: BundleHeader,
    /// The `key_id` of the AuSK signature entry that verified.
    pub signer_key_id: Id16,
    /// The escrow block, decoded, of the header's authority and recovery generation, its signature verified.
    pub manifest: UnsealManifest,
}

/// The bytes of one section of a bundle.
///
/// # Errors
/// [`RefusalKind::OutsideFile`] if the entry does not lie inside `bytes`.
pub fn section_body<'a>(bytes: &'a [u8], e: &SectionEntry) -> Result<&'a [u8], BundleRefusal> {
    slice(bytes, e.offset, e.len)
}

fn slice(bytes: &[u8], off: u64, len: u64) -> Result<&[u8], BundleRefusal> {
    let outside = |what: &str| BundleRefusal::new(RefusalKind::OutsideFile, what);
    let start = usize::try_from(off).map_err(|_| outside("offset out of range"))?;
    let len = usize::try_from(len).map_err(|_| outside("length out of range"))?;
    start
        .checked_add(len)
        .and_then(|end| bytes.get(start..end))
        .ok_or_else(|| outside("a section lies outside the file"))
}

/// Verifies a bundle with the pinned AuSK public key (97-byte SEC1 P-384 point) only: no share, no ARR, no live
/// KMS (`backup-bundle.v1.md` §7, method F35).
///
/// Refuses unless the header parses strictly, the table follows its rules and tiles the file, every section's
/// SHA-256 equals its entry, the signature block parses to the end of the file and its ECDSA entry verifies, and the
/// escrow block is the manifest of the header's authority and recovery generation whose own signature verifies under
/// the same key, and the header's `min_software` is not below that manifest's release floor
/// ([`ReleaseFloor::floor_cmp`]).
///
/// # Errors
/// The first failed check, with its [`RefusalKind`].
pub fn verify_bundle(bytes: &[u8], ausk_public: &[u8]) -> Result<VerifiedBundle, BundleRefusal> {
    use RefusalKind::{
        BadPublicKey, BadSignature, EscrowBlock, EscrowSignature, Layout, MinSoftwareBelowFloor,
        OutsideFile, SectionDigest, SignatureBlock, TooLarge, UnsupportedSignature,
    };
    // SEAM-22 INV-KMS-12: verification reads the bundle and the pinned key only; it never takes a share or ARR.
    if bytes.len() as u64 > BUNDLE_MAX {
        return Err(BundleRefusal::new(
            TooLarge,
            "bundle larger than a reader accepts",
        ));
    }
    let (header, header_len) = BundleHeader::decode(bytes)?;
    // The sections tile the file from the end of the header to the signature block.
    let mut expect =
        u64::try_from(header_len).map_err(|_| BundleRefusal::new(Layout, "header too large"))?;
    for (i, e) in header.sections.iter().enumerate() {
        if e.offset != expect {
            return Err(BundleRefusal::new(
                Layout,
                format!("section {} does not start where the previous ends", i + 1),
            ));
        }
        expect = e
            .offset
            .checked_add(e.len)
            .ok_or_else(|| BundleRefusal::new(Layout, "section offsets overflow"))?;
    }
    if expect != header.signatures_offset {
        return Err(BundleRefusal::new(
            Layout,
            "the signature block does not follow the last section",
        ));
    }
    for (i, e) in header.sections.iter().enumerate() {
        let body = section_body(bytes, e)?;
        if digest(&SHA256, body).as_ref() != e.sha256 {
            return Err(BundleRefusal::new(
                SectionDigest,
                format!(
                    "section {} ({}) does not match its SHA-256",
                    i + 1,
                    section_name(e.kind)
                ),
            ));
        }
    }
    let sig_start = usize::try_from(header.signatures_offset)
        .map_err(|_| BundleRefusal::new(OutsideFile, "offset out of range"))?;
    let sigs = decode_signature_block(bytes.get(sig_start..).ok_or_else(|| {
        BundleRefusal::new(OutsideFile, "the signature block lies outside the file")
    })?)?;
    if ausk_public.len() != P384_SEC1_LEN || ausk_public.first() != Some(&0x04) {
        return Err(BundleRefusal::new(
            BadPublicKey,
            "the pinned AuSK key is not a SEC1 P-384 point",
        ));
    }
    let header_bytes = bytes
        .get(..header_len)
        .ok_or_else(|| BundleRefusal::new(OutsideFile, "header outside the file"))?;
    let input = bundle_signing_input(header_bytes, &header.sections);
    let mut signer = None;
    for s in &sigs {
        match s.sig_alg {
            SigAlg::EcdsaP384Sha384 => {
                UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, ausk_public)
                    .verify(&input, &s.signature)
                    .map_err(|_| {
                        BundleRefusal::new(BadSignature, "the AuSK signature does not verify")
                    })?;
                signer = Some(s.signer_key_id);
            }
            // M2: ML-DSA-65 is not implemented; an entry fails closed rather than being skipped.
            SigAlg::MlDsa65 => {
                return Err(BundleRefusal::new(
                    UnsupportedSignature,
                    "an ml-dsa-65 signature cannot be verified before M2",
                ));
            }
        }
    }
    let signer = signer.ok_or_else(|| {
        BundleRefusal::new(
            SignatureBlock,
            "the bundle has no ecdsa-p384-sha384 signature",
        )
    })?;
    // The escrow block is the authority's manifest of this recovery generation, signed by the same AuSK.
    let escrow = header
        .sections
        .first()
        .ok_or_else(|| BundleRefusal::new(EscrowBlock, "no escrow block"))
        .and_then(|e| {
            section_body(bytes, e)
                .map_err(|_| BundleRefusal::new(OutsideFile, "escrow block outside the file"))
        })?;
    let manifest = UnsealManifest::from_cbe_bytes(escrow)
        .map_err(|e| BundleRefusal::new(EscrowBlock, format!("escrow block refused: {e}")))?;
    if manifest.authority_id != header.authority_id
        || manifest.recovery_generation != header.recovery_generation
    {
        return Err(BundleRefusal::new(
            EscrowBlock,
            "the escrow block is another authority's or generation's manifest",
        ));
    }
    let pinned = [PinnedKey {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: signer,
        public_key: ausk_public,
    }];
    manifest.verify_signatures(&pinned).map_err(|e| {
        BundleRefusal::new(
            EscrowSignature,
            format!("escrow block signature refused: {e}"),
        )
    })?;
    // SEAM-22 INV-KMS-29: the header's release floor is the one a restore enforces, so it may never be below a floor
    // the bundle itself carries: the escrow block's manifest (layout 1's infrastructure section carries none). The
    // restore path (S4.14 slice 3) applies the header floor to the restored store and refuses a binary below it.
    if !matches!(
        header.min_software.floor_cmp(&manifest.min_software),
        Some(Ordering::Equal | Ordering::Greater)
    ) {
        return Err(BundleRefusal::new(
            MinSoftwareBelowFloor,
            format!(
                "header min_software {}@{} is below or not comparable with the escrow manifest's {}@{}",
                header.min_software.artifact_name,
                header.min_software.security_version,
                manifest.min_software.artifact_name,
                manifest.min_software.security_version
            ),
        ));
    }
    Ok(VerifiedBundle {
        header,
        signer_key_id: signer,
        manifest,
    })
}

#[cfg(test)]
mod tests;
