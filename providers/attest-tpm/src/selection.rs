//! The PCR selection a format-4 challenge carries as its opaque provider selector (SEAM-13 §3.27.1 item 1, 0.16;
//! moved here from `nv-stx-identity::evidence` in SEAM-13 0.25).
//!
//! Core carries the selector as bytes it never parses (challenge v2 key 7). This provider builds it from the class's
//! approved reference set ([`PcrSelection::from_reference_set`] → [`PcrSelection::marshal`], the `TPMS_PCR_SELECTION`)
//! and decodes it again at row 6 ([`PcrSelection::from_tpms`], through `EvidenceParser::selector_task`), so the core
//! pipeline compares the quoted selection with the challenge's.

use nv_stx_identity::policy::ReferenceSet;

/// The check-6 task identifier of a TPM quote (SEAM-13 §3.27.1 item 1, 0.13).
pub const TPM2_QUOTE_TASK_ID: &str = "tpm2-quote";

/// `TPM_ALG_SHA256`, the one PCR bank `Tpm20QuoteV1` container v1 accepts (SEAM-13 §3.27.1 item 1).
pub const TPM_ALG_SHA256: u16 = 0x000B;

/// The PCRs a SHA-256 bank selection may name: 0-23 (`sizeofSelect` = 3).
const PCR_COUNT: u8 = 24;

/// The PCR selection the verifier asks a `Tpm20QuoteV1` to cover (SEAM-13 §3.27.1 item 1, 0.16): the SHA-256 bank,
/// PCRs 0-23, never empty. Its [`PcrSelection::marshal`] is the challenge's selector and the single entry of the
/// collector's `TPML_PCR_SELECTION`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PcrSelection {
    /// Bit `i` set = PCR `i` selected (bits 0-23).
    mask: u32,
}

/// Why a PCR selection could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PcrSelectionError {
    /// No PCR selected: container v1 refuses an empty selection.
    Empty,
    /// A PCR index above 23.
    IndexOutOfRange,
    /// The same PCR named twice.
    Duplicate,
    /// A reference measurement outside the SHA-256 bank (`alg` ≠ `TPM_ALG_SHA256`).
    WrongBank,
    /// A reference measurement whose digest is not 32 bytes.
    WrongDigestLength,
    /// A `TPMS_PCR_SELECTION` that is not 6 bytes with `sizeofSelect` 3 (0.18, `PcrSelection::from_tpms`).
    BadEncoding,
}

impl PcrSelection {
    /// A selection of the given PCR indices (any order; each 0-23, no duplicate, not empty).
    pub fn from_indices(indices: &[u8]) -> Result<Self, PcrSelectionError> {
        let mut mask = 0u32;
        for &i in indices {
            if i >= PCR_COUNT {
                return Err(PcrSelectionError::IndexOutOfRange);
            }
            let bit = 1u32 << i;
            if mask & bit != 0 {
                return Err(PcrSelectionError::Duplicate);
            }
            mask |= bit;
        }
        if mask == 0 {
            return Err(PcrSelectionError::Empty);
        }
        Ok(Self { mask })
    }

    /// The selection a reference set approves (SEAM-13 §3.27.1 item 1, 0.16): exactly the set's PCR indices, since
    /// check 7 compares the quoted values with the set exactly. Every approved measurement must be a SHA-256 bank
    /// PCR (`alg` `TPM_ALG_SHA256`, index 0-23, a 32-byte digest); anything else is not a TPM reference set.
    pub fn from_reference_set(refs: &ReferenceSet) -> Result<Self, PcrSelectionError> {
        let mut indices = Vec::new();
        for m in refs.measurements() {
            if m.alg != TPM_ALG_SHA256 {
                return Err(PcrSelectionError::WrongBank);
            }
            if m.digest.len() != 32 {
                return Err(PcrSelectionError::WrongDigestLength);
            }
            let i = u8::try_from(m.index).map_err(|_| PcrSelectionError::IndexOutOfRange)?;
            indices.push(i);
        }
        Self::from_indices(&indices)
    }

    /// The selected PCR indices, ascending.
    pub fn indices(&self) -> Vec<u8> {
        (0..PCR_COUNT)
            .filter(|i| self.mask & (1u32 << i) != 0)
            .collect()
    }

    /// The `TPMS_PCR_SELECTION` (TPM 2.0 Library Specification Part 2): `hash` `TPM_ALG_SHA256` (big-endian),
    /// `sizeofSelect` 3, then `pcrSelect`, where bit `j` of byte `i` selects PCR `8i + j`. The challenge carries it as
    /// its selector; the collector sends it as the single entry of the quote's `TPML_PCR_SELECTION`.
    pub fn marshal(&self) -> [u8; 6] {
        let [b0, b1, b2, _] = self.mask.to_le_bytes();
        let [h0, h1] = TPM_ALG_SHA256.to_be_bytes();
        [h0, h1, 3, b0, b1, b2]
    }

    /// The selection a `TPMS_PCR_SELECTION` names (the inverse of [`PcrSelection::marshal`], SEAM-13 0.18): exactly
    /// 6 bytes, `hash` `TPM_ALG_SHA256`, `sizeofSelect` 3 and a non-empty bitmap. Anything else is refused, so a
    /// challenge can never ask for another bank or for PCRs beyond 23.
    pub fn from_tpms(bytes: &[u8]) -> Result<Self, PcrSelectionError> {
        let [h0, h1, size, b0, b1, b2] = bytes else {
            return Err(PcrSelectionError::BadEncoding);
        };
        if u16::from_be_bytes([*h0, *h1]) != TPM_ALG_SHA256 {
            return Err(PcrSelectionError::WrongBank);
        }
        if *size != 3 {
            return Err(PcrSelectionError::BadEncoding);
        }
        let mask = u32::from_le_bytes([*b0, *b1, *b2, 0]);
        if mask == 0 {
            return Err(PcrSelectionError::Empty);
        }
        Ok(Self { mask })
    }

    /// The check-6 target: `sha256:<comma-separated ascending indices>`, the one formatting both the challenge's
    /// selector and the quote parser use.
    pub fn target(&self) -> String {
        pcr_target(&self.indices())
    }
}

/// `sha256:<comma-separated indices>`, in the order given (callers pass ascending indices).
pub(crate) fn pcr_target(indices: &[u8]) -> String {
    let list: Vec<String> = indices.iter().map(u8::to_string).collect();
    format!("sha256:{}", list.join(","))
}
