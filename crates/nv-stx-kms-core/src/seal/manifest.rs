//! Canonical bytes of [`EscrowRecord`] (struct `0x2205`, family 0x05 and inside the manifest) and [`UnsealManifest`]
//! (struct `0x22A0`, the non-secret unseal manifest): SEAM-22 §3.14 "Canonical encodings" (0.9), DM-CBE/1 (SEAM-02
//! §3.16).
//!
//! The manifest holds only wrapped material and commitments, so a sealed member can run the officer ceremony without
//! reading SEK-encrypted state (SEAM-22 §3.14). Every value has exactly one encoding; a decoder accepts only bytes the
//! encoder would produce, and the encoder refuses what could not decode. Pure byte code with no I/O, no clock and no
//! platform assumption (operator directive D35). Signing and verifying with AuSK, and writing the file, are later
//! slices: this module fixes the bytes and the signing input only.

use std::fmt;
use std::num::NonZeroU32;

use aws_lc_rs::rand::SecureRandom;
use aws_lc_rs::signature::{ECDSA_P384_SHA384_ASN1, EcdsaKeyPair, UnparsedPublicKey};
use nv_stx_kms_proto::registry::SigAlg;
use nv_stx_types::canon::{Cbe, Reader, Writer};
use nv_stx_types::error::DomainError;
use nv_stx_types::scope::NamespaceScope;

use crate::hierarchy::{EscrowContext, EscrowSecret, Id16};

/// `EscrowRecord` v1 struct code (SEAM-22 §3.12 family 0x05; §3.14).
pub const ESCROW_RECORD_STRUCT_CODE: u16 = 0x2205;
/// `UnsealManifest` v1 struct code (SEAM-22 §3.14; block `0x22A0-0x22BF` for KMS documents outside the state store).
pub const UNSEAL_MANIFEST_STRUCT_CODE: u16 = 0x22A0;
/// The only schema version of both structs.
pub const MANIFEST_CBE_SCHEMA_VERSION: u16 = 1;
/// Domain-separation prefix of the manifest's signing input (SEAM-22 §3.14).
pub const UNSEAL_MANIFEST_SIGNING_PREFIX: &[u8] = b"nvstx-kms-unseal-manifest-v1";
/// Length of `wrapped`: `kms-kwp-ctx-v1` (AES-256-KWP) of a 32-byte secret.
pub const WRAPPED_LEN: usize = 40;
/// Most shares (SEAM-22 §3.14: `k ≤ n ≤ 16`).
pub const MAX_SHARES: u8 = 16;
/// Most SEK escrows one manifest carries.
pub const MAX_SEK_ESCROWS: u32 = 64;
/// Most signatures (one per `SigAlg`: M1 ECDSA P-384, M2 plus ML-DSA-65).
pub const MAX_SIGNATURES: u32 = 2;

const SCOPE_AUTHORITY: u16 = 0x0001;
const SCOPE_NAMESPACE: u16 = 0x0002;
const KIND_SEK: u16 = 0x0001;
const KIND_NSK: u16 = 0x0002;
const KIND_CANARY: u16 = 0x0003;
/// Smallest `EscrowRecord`: header 4 + scope 2 + kind 2 + generation 8 + option tag 1 + wrapped 40 + commitment 32.
const MIN_ESCROW: usize = 4 + 2 + 2 + 8 + 1 + WRAPPED_LEN + 32;
const OFFICER_LEN: usize = 16 + 16 + 1;
/// Smallest signature entry: alg 2 + signer 16 + length 2.
const MIN_SIGNATURE: usize = 2 + 16 + 2;

/// Why bytes were refused, or a value could not be encoded. Class order is the decoder's refusal order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestCbeError {
    /// A struct code other than the expected one.
    StructCode(u16),
    /// A schema version other than 1.
    SchemaVersion(u16),
    /// Truncated, trailing or otherwise malformed bytes (including an option tag other than 0 or 1).
    Malformed,
    /// A count outside its bounds, or above what the remaining bytes can hold.
    ItemCount,
    /// An unknown enum code.
    UnknownVariant {
        /// Which enum.
        kind: &'static str,
        /// The code.
        code: u16,
    },
    /// A decoded value that breaks a rule of SEAM-22 §3.14; names the field.
    Invalid(&'static str),
}

impl fmt::Display for ManifestCbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StructCode(c) => write!(f, "unexpected struct code {c:#06x}"),
            Self::SchemaVersion(v) => write!(f, "unknown schema version {v}"),
            Self::Malformed => f.write_str("malformed encoding"),
            Self::ItemCount => f.write_str("item count out of bounds"),
            Self::UnknownVariant { kind, code } => write!(f, "unknown {kind} code {code:#06x}"),
            Self::Invalid(field) => write!(f, "invalid {field}"),
        }
    }
}

impl std::error::Error for ManifestCbeError {}

fn prim<T>(r: Result<T, DomainError>) -> Result<T, ManifestCbeError> {
    r.map_err(|_| ManifestCbeError::Malformed)
}

fn header(w: &mut Writer, code: u16) {
    w.u16(code);
    w.u16(MANIFEST_CBE_SCHEMA_VERSION);
}

// SEAM-22 INV-KMS-34: an unknown struct code or schema version is refused before any field is read (INV-KMS-29).
fn read_header(r: &mut Reader<'_>, expected: u16) -> Result<(), ManifestCbeError> {
    let code = prim(r.u16())?;
    if code != expected {
        return Err(ManifestCbeError::StructCode(code));
    }
    let version = prim(r.u16())?;
    if version != MANIFEST_CBE_SCHEMA_VERSION {
        return Err(ManifestCbeError::SchemaVersion(version));
    }
    Ok(())
}

/// A count that the remaining bytes can hold at `min_item` bytes per item (the allocation guard).
fn read_count(r: &mut Reader<'_>, min_item: usize) -> Result<usize, ManifestCbeError> {
    let n = usize::try_from(prim(r.u32())?).map_err(|_| ManifestCbeError::ItemCount)?;
    let need = n.checked_mul(min_item).ok_or(ManifestCbeError::ItemCount)?;
    if need > r.remaining() {
        return Err(ManifestCbeError::ItemCount);
    }
    Ok(n)
}

fn count_u32(n: usize) -> Result<u32, ManifestCbeError> {
    u32::try_from(n).map_err(|_| ManifestCbeError::ItemCount)
}

fn nonzero_id(id: &Id16, field: &'static str) -> Result<(), ManifestCbeError> {
    if id.0 == [0u8; 16] {
        Err(ManifestCbeError::Invalid(field))
    } else {
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------------------------
// EscrowRecord

/// `EscrowScope` (enum u16).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EscrowScope {
    /// `0x0001`: authority-scoped (SEK, canary).
    Authority,
    /// `0x0002`: one namespace (NSK).
    Namespace(NamespaceScope),
}

/// `SecretKind` (u16; the same codes as `EscrowContext.secret_kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretKind {
    /// `0x0001`.
    Sek,
    /// `0x0002`.
    Nsk,
    /// `0x0003`.
    Canary,
}

/// `EscrowRecord` v1 (struct `0x2205`): one secret wrapped under ARR, with its commitment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EscrowRecord {
    /// Authority or namespace.
    pub scope: EscrowScope,
    /// Which secret.
    pub secret_kind: SecretKind,
    /// `RecoveryGeneration` of the ARR that wraps it.
    pub recovery_generation: u64,
    /// `SekGeneration`: `Some` exactly for SEK.
    pub secret_generation: Option<NonZeroU32>,
    /// `kms-kwp-ctx-v1(ARR, EscrowContext, secret)`.
    pub wrapped: [u8; WRAPPED_LEN],
    /// `HMAC-SHA-256(secret, "nvstx-kms-commit-v1" ‖ EscrowContext)`.
    pub commitment: [u8; 32],
}

impl EscrowRecord {
    /// SEAM-22 §3.14 consistency: SEK ⇔ Authority and `Some`; canary ⇒ Authority and `None`; NSK ⇒ Namespace and
    /// `None`.
    fn check(&self) -> Result<(), ManifestCbeError> {
        let ok = matches!(
            (self.secret_kind, self.scope, self.secret_generation),
            (SecretKind::Sek, EscrowScope::Authority, Some(_))
                | (SecretKind::Canary, EscrowScope::Authority, None)
                | (SecretKind::Nsk, EscrowScope::Namespace(_), None)
        );
        if ok {
            Ok(())
        } else {
            Err(ManifestCbeError::Invalid(
                "escrow scope, kind and generation",
            ))
        }
    }

    /// The `EscrowContext` this record's `wrapped` and `commitment` are bound to, so record and context cannot
    /// disagree.
    ///
    /// # Errors
    /// [`ManifestCbeError::Invalid`] if the record breaks the consistency rules.
    pub fn escrow_context(
        &self,
        authority_id: Id16,
        authority_epoch: u32,
    ) -> Result<EscrowContext, ManifestCbeError> {
        self.check()?;
        let secret = match (self.secret_kind, self.scope, self.secret_generation) {
            (SecretKind::Sek, _, Some(generation)) => EscrowSecret::Sek { generation },
            (SecretKind::Nsk, EscrowScope::Namespace(scope), _) => {
                let b = scope.to_cbe_vec();
                let (t, n) = b.split_at(16);
                let id = |s: &[u8]| -> Result<Id16, ManifestCbeError> {
                    s.try_into()
                        .map(Id16)
                        .map_err(|_| ManifestCbeError::Invalid("namespace scope"))
                };
                EscrowSecret::Nsk {
                    tenant_id: id(t)?,
                    namespace_id: id(n)?,
                }
            }
            _ => EscrowSecret::Canary,
        };
        Ok(EscrowContext {
            authority_id,
            authority_epoch,
            secret,
            recovery_generation: self.recovery_generation,
        })
    }

    fn encode_into(&self, w: &mut Writer) {
        header(w, ESCROW_RECORD_STRUCT_CODE);
        match self.scope {
            EscrowScope::Authority => w.u16(SCOPE_AUTHORITY),
            EscrowScope::Namespace(s) => {
                w.u16(SCOPE_NAMESPACE);
                s.encode(w);
            }
        }
        w.u16(match self.secret_kind {
            SecretKind::Sek => KIND_SEK,
            SecretKind::Nsk => KIND_NSK,
            SecretKind::Canary => KIND_CANARY,
        });
        w.u64(self.recovery_generation);
        match self.secret_generation {
            None => w.u8(0),
            Some(g) => {
                w.u8(1);
                w.u32(g.get());
            }
        }
        w.raw(&self.wrapped);
        w.raw(&self.commitment);
    }

    fn decode_from(r: &mut Reader<'_>) -> Result<EscrowRecord, ManifestCbeError> {
        read_header(r, ESCROW_RECORD_STRUCT_CODE)?;
        let scope = match prim(r.u16())? {
            SCOPE_AUTHORITY => EscrowScope::Authority,
            SCOPE_NAMESPACE => EscrowScope::Namespace(prim(NamespaceScope::decode(r))?),
            code => {
                return Err(ManifestCbeError::UnknownVariant {
                    kind: "EscrowScope",
                    code,
                });
            }
        };
        let secret_kind = match prim(r.u16())? {
            KIND_SEK => SecretKind::Sek,
            KIND_NSK => SecretKind::Nsk,
            KIND_CANARY => SecretKind::Canary,
            code => {
                return Err(ManifestCbeError::UnknownVariant {
                    kind: "SecretKind",
                    code,
                });
            }
        };
        let recovery_generation = prim(r.u64())?;
        let secret_generation = match prim(r.u8())? {
            0 => None,
            1 => Some(
                NonZeroU32::new(prim(r.u32())?)
                    .ok_or(ManifestCbeError::Invalid("secret_generation"))?,
            ),
            _ => return Err(ManifestCbeError::Malformed),
        };
        let rec = EscrowRecord {
            scope,
            secret_kind,
            recovery_generation,
            secret_generation,
            wrapped: prim(r.array())?,
            commitment: prim(r.array())?,
        };
        Ok(rec)
    }

    /// The canonical bytes.
    ///
    /// # Errors
    /// [`ManifestCbeError::Invalid`] if the record breaks the consistency rules (it could not decode).
    pub fn to_cbe_bytes(&self) -> Result<Vec<u8>, ManifestCbeError> {
        self.check()?;
        let mut w = Writer::new();
        self.encode_into(&mut w);
        Ok(w.into_bytes())
    }

    /// Decodes exactly one record.
    ///
    /// # Errors
    /// The refusal class (struct code, schema version, malformed, unknown variant, invalid).
    pub fn from_cbe_bytes(bytes: &[u8]) -> Result<EscrowRecord, ManifestCbeError> {
        let mut r = Reader::new(bytes);
        let rec = EscrowRecord::decode_from(&mut r)?;
        prim(r.finish())?;
        rec.check()?;
        Ok(rec)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// UnsealManifest

/// One officer: IDs and the officer's share `x`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfficerEntry {
    /// `OfficerId` (SEAM-22 0x0072), 16 bytes.
    pub officer_id: Id16,
    /// `PrincipalId` (SEAM-14), 16 bytes.
    pub principal_id: Id16,
    /// The officer's share `x`, `1..=share_count`.
    pub share_x: u8,
}

/// The release floor: the SEAM-19 anti-rollback counter of one artifact (SEAM-19 `security_version`,
/// `TrustPolicy.anti_rollback`). A binary whose `security_version` is lower refuses to unseal (INV-KMS-29).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseFloor {
    /// SEAM-19 artifact name, `[a-z0-9-]{1,64}`.
    pub artifact_name: String,
    /// Minimum `security_version`.
    pub security_version: u32,
}

impl ReleaseFloor {
    /// The SEAM-19 anti-rollback order of two floors: floors of one artifact compare by `security_version`; floors of
    /// two artifacts are not comparable (`None`). The same order the store's format guard and
    /// `Store::init_authority` apply (INV-KMS-29); never a string order.
    #[must_use]
    pub fn floor_cmp(&self, other: &ReleaseFloor) -> Option<std::cmp::Ordering> {
        (self.artifact_name == other.artifact_name)
            .then(|| self.security_version.cmp(&other.security_version))
    }
}

pub(crate) fn artifact_name_ok(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// One signature over the manifest's signing input (the SEAM-15 §3.18 entry form).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordSignature {
    /// Algorithm.
    pub sig_alg: SigAlg,
    /// The AuSK `key_id`.
    pub signer_key_id: Id16,
    /// The signature bytes (opaque here; verified after unseal).
    pub signature: Vec<u8>,
}

/// `UnsealManifest` v1 (struct `0x22A0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsealManifest {
    /// `KeyAuthorityId`, 16 bytes.
    pub authority_id: Id16,
    /// `AuthorityEpoch`.
    pub epoch: u32,
    /// `RecoveryGeneration` of the current ARR.
    pub recovery_generation: u64,
    /// k.
    pub threshold: u8,
    /// n.
    pub share_count: u8,
    /// One per share, strictly ascending by `share_x`.
    pub officers: Vec<OfficerEntry>,
    /// `HMAC-SHA-256(ARR, "nvstx-kms-commit-v1" ‖ ArrCommitContext)`.
    pub arr_commitment: [u8; 32],
    /// SEK escrows, strictly ascending by `SekGeneration`.
    pub sek_escrows: Vec<EscrowRecord>,
    /// The recovery-test canary escrow.
    pub canary_escrow: EscrowRecord,
    /// Refuse unseal below this release.
    pub min_software: ReleaseFloor,
    /// `Meta/store_format`.
    pub store_format: u16,
    /// AuSK signatures over [`UnsealManifest::signing_input`].
    pub signatures: Vec<RecordSignature>,
}

impl UnsealManifest {
    /// Every rule of SEAM-22 §3.14 that is not a count or a byte-level rule.
    fn check(&self) -> Result<(), ManifestCbeError> {
        self.check_body()?;
        self.check_signatures()
    }

    /// The rules on everything the signing input covers (all fields but the signatures).
    fn check_body(&self) -> Result<(), ManifestCbeError> {
        use ManifestCbeError::{Invalid, ItemCount};
        nonzero_id(&self.authority_id, "authority_id")?;
        if self.threshold == 0 || self.threshold > self.share_count || self.share_count > MAX_SHARES
        {
            return Err(Invalid("threshold and share_count"));
        }
        if self.officers.len() != usize::from(self.share_count) {
            return Err(Invalid("officers count"));
        }
        let mut prev_x = 0u8;
        for (i, o) in self.officers.iter().enumerate() {
            nonzero_id(&o.officer_id, "officer_id")?;
            nonzero_id(&o.principal_id, "principal_id")?;
            if o.share_x <= prev_x || o.share_x > self.share_count {
                return Err(Invalid("share_x order"));
            }
            prev_x = o.share_x;
            if self
                .officers
                .iter()
                .take(i)
                .any(|p| p.officer_id == o.officer_id)
            {
                return Err(Invalid("duplicate officer_id"));
            }
        }
        if self.sek_escrows.is_empty() || self.sek_escrows.len() > MAX_SEK_ESCROWS as usize {
            return Err(ItemCount);
        }
        let mut prev_gen = 0u32;
        for e in &self.sek_escrows {
            e.check()?;
            let g = match (e.secret_kind, e.secret_generation) {
                (SecretKind::Sek, Some(g)) => g.get(),
                _ => return Err(Invalid("sek_escrows kind")),
            };
            if e.recovery_generation != self.recovery_generation {
                return Err(Invalid("sek_escrows recovery_generation"));
            }
            if g <= prev_gen {
                return Err(Invalid("sek_escrows order"));
            }
            prev_gen = g;
        }
        self.canary_escrow.check()?;
        if self.canary_escrow.secret_kind != SecretKind::Canary {
            return Err(Invalid("canary_escrow kind"));
        }
        if self.canary_escrow.recovery_generation != self.recovery_generation {
            return Err(Invalid("canary_escrow recovery_generation"));
        }
        if !artifact_name_ok(&self.min_software.artifact_name) {
            return Err(Invalid("min_software.artifact_name"));
        }
        if self.store_format == 0 {
            return Err(Invalid("store_format"));
        }
        Ok(())
    }

    /// The rules on the signature list.
    fn check_signatures(&self) -> Result<(), ManifestCbeError> {
        use ManifestCbeError::{Invalid, ItemCount};
        if self.signatures.is_empty() || self.signatures.len() > MAX_SIGNATURES as usize {
            return Err(ItemCount);
        }
        for (i, s) in self.signatures.iter().enumerate() {
            nonzero_id(&s.signer_key_id, "signer_key_id")?;
            if s.signature.is_empty() || s.signature.len() > usize::from(u16::MAX) {
                return Err(Invalid("signature"));
            }
            if self
                .signatures
                .iter()
                .take(i)
                .any(|p| p.sig_alg == s.sig_alg)
            {
                return Err(Invalid("duplicate sig_alg"));
            }
        }
        Ok(())
    }

    /// The bytes from the struct header up to, not including, the signatures count.
    fn encode_body(&self, w: &mut Writer) -> Result<(), ManifestCbeError> {
        header(w, UNSEAL_MANIFEST_STRUCT_CODE);
        w.raw(&self.authority_id.0);
        w.u32(self.epoch);
        w.u64(self.recovery_generation);
        w.u8(self.threshold);
        w.u8(self.share_count);
        w.u32(count_u32(self.officers.len())?);
        for o in &self.officers {
            w.raw(&o.officer_id.0);
            w.raw(&o.principal_id.0);
            w.u8(o.share_x);
        }
        w.raw(&self.arr_commitment);
        w.u32(count_u32(self.sek_escrows.len())?);
        for e in &self.sek_escrows {
            e.encode_into(w);
        }
        self.canary_escrow.encode_into(w);
        let name = self.min_software.artifact_name.as_bytes();
        w.u8(u8::try_from(name.len())
            .map_err(|_| ManifestCbeError::Invalid("min_software.artifact_name"))?);
        w.raw(name);
        w.u32(self.min_software.security_version);
        w.u16(self.store_format);
        Ok(())
    }

    /// The signing input: `"nvstx-kms-unseal-manifest-v1"` ‖ the manifest bytes up to, not including, the signatures
    /// count. Every signature covers the same input; the prefix separates it from every other use of AuSK.
    ///
    /// It covers no signature, so it is defined (and checked) before the first signature exists.
    ///
    /// # Errors
    /// As [`UnsealManifest::to_cbe_bytes`], for the body rules only.
    pub fn signing_input(&self) -> Result<Vec<u8>, ManifestCbeError> {
        self.check_body()?;
        let mut w = Writer::new();
        w.raw(UNSEAL_MANIFEST_SIGNING_PREFIX);
        self.encode_body(&mut w)?;
        Ok(w.into_bytes())
    }

    /// The canonical bytes.
    ///
    /// # Errors
    /// The class a decoder would refuse the value with ([`ManifestCbeError::ItemCount`] or
    /// [`ManifestCbeError::Invalid`]): an encoding is produced only if it decodes.
    pub fn to_cbe_bytes(&self) -> Result<Vec<u8>, ManifestCbeError> {
        self.check()?;
        let mut w = Writer::new();
        self.encode_body(&mut w)?;
        w.u32(count_u32(self.signatures.len())?);
        for s in &self.signatures {
            w.u16(s.sig_alg as u16);
            w.raw(&s.signer_key_id.0);
            w.bytes16(&s.signature)
                .map_err(|_| ManifestCbeError::Invalid("signature"))?;
        }
        Ok(w.into_bytes())
    }

    /// Decodes exactly one manifest.
    ///
    /// # Errors
    /// The refusal class, in the order struct code, schema version, malformed, counts, unknown variants, invalid.
    pub fn from_cbe_bytes(bytes: &[u8]) -> Result<UnsealManifest, ManifestCbeError> {
        let mut r = Reader::new(bytes);
        read_header(&mut r, UNSEAL_MANIFEST_STRUCT_CODE)?;
        let authority_id = Id16(prim(r.array())?);
        let epoch = prim(r.u32())?;
        let recovery_generation = prim(r.u64())?;
        let threshold = prim(r.u8())?;
        let share_count = prim(r.u8())?;
        let n = read_count(&mut r, OFFICER_LEN)?;
        let mut officers = Vec::with_capacity(n);
        for _ in 0..n {
            officers.push(OfficerEntry {
                officer_id: Id16(prim(r.array())?),
                principal_id: Id16(prim(r.array())?),
                share_x: prim(r.u8())?,
            });
        }
        let arr_commitment = prim(r.array())?;
        let n = read_count(&mut r, MIN_ESCROW)?;
        if n == 0 || n > MAX_SEK_ESCROWS as usize {
            return Err(ManifestCbeError::ItemCount);
        }
        let mut sek_escrows = Vec::with_capacity(n);
        for _ in 0..n {
            sek_escrows.push(EscrowRecord::decode_from(&mut r)?);
        }
        let canary_escrow = EscrowRecord::decode_from(&mut r)?;
        let len = usize::from(prim(r.u8())?);
        let name = prim(r.take(len))?;
        let artifact_name = String::from_utf8(name.to_vec())
            .map_err(|_| ManifestCbeError::Invalid("min_software.artifact_name"))?;
        let min_software = ReleaseFloor {
            artifact_name,
            security_version: prim(r.u32())?,
        };
        let store_format = prim(r.u16())?;
        let n = read_count(&mut r, MIN_SIGNATURE)?;
        if n == 0 || n > MAX_SIGNATURES as usize {
            return Err(ManifestCbeError::ItemCount);
        }
        let mut signatures = Vec::with_capacity(n);
        for _ in 0..n {
            let code = prim(r.u16())?;
            let sig_alg =
                SigAlg::from_code(code).map_err(|_| ManifestCbeError::UnknownVariant {
                    kind: "SigAlg",
                    code,
                })?;
            let signer_key_id = Id16(prim(r.array())?);
            let signature = prim(r.bytes16())?.to_vec();
            signatures.push(RecordSignature {
                sig_alg,
                signer_key_id,
                signature,
            });
        }
        prim(r.finish())?;
        let m = UnsealManifest {
            authority_id,
            epoch,
            recovery_generation,
            threshold,
            share_count,
            officers,
            arr_commitment,
            sek_escrows,
            canary_escrow,
            min_software,
            store_format,
            signatures,
        };
        m.check()?;
        Ok(m)
    }

    /// Signs with an AuSK ECDSA P-384 key (SEAM-15 §3.18 `0x0001 ecdsa-p384-sha384`: DER over SHA-384 of the
    /// signing input) and puts the entry in place of any earlier entry of that algorithm.
    ///
    /// # Errors
    /// [`ManifestSigError::Encoding`] if the body breaks a §3.14 rule or the result could not encode;
    /// [`ManifestSigError::Sign`] if the library refuses to sign.
    pub fn sign_ecdsa_p384(
        &mut self,
        key: &EcdsaKeyPair,
        signer_key_id: Id16,
        rng: &dyn SecureRandom,
    ) -> Result<(), ManifestSigError> {
        let input = self.signing_input().map_err(ManifestSigError::Encoding)?;
        // SEAM-15 OD-KEY-23: the AuSK signing key's state lives in aws-lc's heap, outside the locked arena.
        let sig = key.sign(rng, &input).map_err(|_| ManifestSigError::Sign)?;
        self.signatures
            .retain(|s| s.sig_alg != SigAlg::EcdsaP384Sha384);
        self.signatures.push(RecordSignature {
            sig_alg: SigAlg::EcdsaP384Sha384,
            signer_key_id,
            signature: sig.as_ref().to_vec(),
        });
        self.signatures.sort_by_key(|s| s.sig_alg as u16);
        self.check().map_err(ManifestSigError::Encoding)
    }

    /// Verifies every signature entry against the pinned AuSK keys (the development trust anchor, SEAM-22 §3.18).
    /// Every entry must name a pinned key of the same algorithm and must verify, so no entry is ever skipped; an
    /// `ml-dsa-65` entry is [`ManifestSigError::Unsupported`] in M1 and fails closed.
    ///
    /// # Errors
    /// The first failing entry's class.
    pub fn verify_signatures(&self, pinned: &[PinnedKey<'_>]) -> Result<(), ManifestSigError> {
        // SEAM-22 INV-KMS-29: a manifest whose signature does not verify is never trusted for unseal.
        let input = self.signing_input().map_err(ManifestSigError::Encoding)?;
        verify_record_signatures(&input, &self.signatures, pinned)
    }
}

/// Verifies a list of AuSK [`RecordSignature`] entries over `input` against the pinned keys: the list is non-empty,
/// every entry names a pinned key of its algorithm and verifies, so no entry is ever skipped; an `ml-dsa-65` entry is
/// [`ManifestSigError::Unsupported`] in M1 and fails closed. Shared by the unseal manifest and the store's Meta
/// signature (SEAM-22 §3.12).
///
/// # Errors
/// The first failing entry's class; an empty list is `Encoding(ItemCount)`.
pub(crate) fn verify_record_signatures(
    input: &[u8],
    signatures: &[RecordSignature],
    pinned: &[PinnedKey<'_>],
) -> Result<(), ManifestSigError> {
    if signatures.is_empty() {
        return Err(ManifestSigError::Encoding(ManifestCbeError::ItemCount));
    }
    for s in signatures {
        let key = pinned
            .iter()
            .find(|p| p.sig_alg == s.sig_alg && p.signer_key_id == s.signer_key_id)
            .ok_or(ManifestSigError::NoPinnedKey)?;
        match s.sig_alg {
            SigAlg::EcdsaP384Sha384 => {
                if key.public_key.len() != P384_SEC1_LEN || key.public_key.first() != Some(&0x04) {
                    return Err(ManifestSigError::BadPublicKey);
                }
                UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, key.public_key)
                    .verify(input, &s.signature)
                    .map_err(|_| ManifestSigError::BadSignature)?;
            }
            SigAlg::MlDsa65 => return Err(ManifestSigError::Unsupported),
        }
    }
    Ok(())
}

/// Length of an ECDSA P-384 public key in SEC1 uncompressed form (`0x04 ‖ X ‖ Y`, SEAM-15 §3.18).
pub const P384_SEC1_LEN: usize = 97;

/// A pinned AuSK public key (the development authority trust anchor, SEAM-22 §3.18).
#[derive(Debug, Clone, Copy)]
pub struct PinnedKey<'a> {
    /// Algorithm.
    pub sig_alg: SigAlg,
    /// The AuSK `key_id` the manifest's entries name.
    pub signer_key_id: Id16,
    /// The public key: for `ecdsa-p384-sha384`, the SEC1 uncompressed point (97 bytes).
    pub public_key: &'a [u8],
}

/// Why a manifest could not be signed or its signatures did not verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestSigError {
    /// The manifest breaks a §3.14 rule.
    Encoding(ManifestCbeError),
    /// An entry names no pinned key of its algorithm.
    NoPinnedKey,
    /// The pinned public key is not a 97-byte SEC1 uncompressed point.
    BadPublicKey,
    /// The signature does not verify.
    BadSignature,
    /// The algorithm cannot be verified in this release (`ml-dsa-65` before M2).
    Unsupported,
    /// The library refused to sign.
    Sign,
}

impl fmt::Display for ManifestSigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Encoding(e) => write!(f, "manifest: {e}"),
            Self::NoPinnedKey => f.write_str("no pinned AuSK key for a signature entry"),
            Self::BadPublicKey => f.write_str("pinned AuSK key is not a SEC1 P-384 point"),
            Self::BadSignature => f.write_str("manifest signature does not verify"),
            Self::Unsupported => f.write_str("signature algorithm not verifiable in this release"),
            Self::Sign => f.write_str("signing failed"),
        }
    }
}

impl std::error::Error for ManifestSigError {}
