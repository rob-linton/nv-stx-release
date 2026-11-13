//! Processing types shared by the metadata store, the object engine and the extension host (SEAM-02 §3.18
//! `processing`). DM hosts them so that `nv-stx-metadata` (L2) and `nv-stx-object-io` (L4) need no edge to
//! `nv-stx-extension-api`; SEAM-16 owns their meaning. So far: `ReleaseState`, `EvidenceState` and `ReceiptRef`.

use core::fmt;

use crate::id::{BindingId, BindingKind, IdKind, ReceiptId, ReceiptKind, TypedId};

// SEAM-16 OD-EXT-02: recommended default (a), the shared processing enums live in nv-stx-types; the decision stays open
/// The version-level access and release decision (SEAM-16 §3.16.3), kept separate from per-gate evidence. The six
/// values and their order are SEAM-05's. It has no DM-CBE form: SEAM-03 §3.6.7 encodes it in the `0x81` release row
/// as a proto3 enum (1..6 in this order, 0 refused), in `nv-stx-metadata`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReleaseState {
    /// Every required gate is clean for the exact version; ordinary reads may proceed.
    Released,
    /// A required gate has not yet reported clean; reads stay blocked.
    Pending,
    /// A required gate reported malicious and the owner's policy denies the version.
    Denied,
    /// A gate was indeterminate under its declared failure policy.
    Indeterminate,
    /// A gate failed under its declared failure policy.
    Error,
    /// A receipt expired under a `revalidate-on-expiry` binding.
    Expired,
}

// SEAM-16 OD-EXT-02: recommended default (a), beside ReleaseState; OD-EXT-09: the MKT wire names are kept
/// One gate's evidence for one candidate (SEAM-16 §3.16.2), kept separate from the version's [`ReleaseState`]. `Clean`
/// is the generic success and `Malicious` the generic reject.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EvidenceState {
    /// The plan requires the gate and no receipt has answered yet.
    Pending,
    /// A receipt allowed the candidate with the required coverage.
    Clean,
    /// A receipt denied the candidate.
    Malicious,
    /// A receipt could not decide.
    Indeterminate,
    /// The gate failed: an error verdict, a timeout or a lost worker.
    Error,
    /// A clean receipt's expiry passed.
    Expired,
}

impl EvidenceState {
    /// The u8 code a [`ReceiptRef`] v1 carries: 1..6 in the declared order (0 is never written).
    pub const fn code(self) -> u8 {
        match self {
            Self::Pending => 1,
            Self::Clean => 2,
            Self::Malicious => 3,
            Self::Indeterminate => 4,
            Self::Error => 5,
            Self::Expired => 6,
        }
    }

    /// The state of a code; `None` for 0 and for any code above 6.
    pub const fn from_code(c: u8) -> Option<Self> {
        match c {
            1 => Some(Self::Pending),
            2 => Some(Self::Clean),
            3 => Some(Self::Malicious),
            4 => Some(Self::Indeterminate),
            5 => Some(Self::Error),
            6 => Some(Self::Expired),
            _ => None,
        }
    }
}

/// The version byte of a v1 [`ReceiptRef`].
pub const RECEIPT_REF_V1: u8 = 0x01;

/// The exact length of a v1 [`ReceiptRef`]: version 1, receipt (kind code 2 + 16), binding (kind code 2 + 16), hook 2,
/// evidence 1, expiry presence 1 and expiry 8.
pub const RECEIPT_REF_V1_LEN: usize = 49;

// SEAM-16 OD-EXT-02: recommended default (a), beside ReleaseState and EvidenceState (pilot rule 7b.2); S3.3 WP-D2-03
/// A persisted reference to one gate receipt the kernel's release decision counted (SEAM-05 §3.13 `ReleaseDecision`,
/// SEAM-16 §3.16.2): the entries of the version release row's `required_receipts` (SEAM-03 §3.6.7, ProcessingState
/// `0x81`). It names the receipt and what it established, never the receipt's full record: the row's key already names
/// the candidate, and the row carries the binding-set generation.
///
/// A `ReceiptRef` names no namespace. A referenced receipt is looked up only through the release row's own SEAM-03
/// `MetadataScope`, never across namespaces (SEAM-02 INV-DM-33).
///
/// v1 bytes (fixed, [`RECEIPT_REF_V1_LEN`] bytes, big-endian): [`RECEIPT_REF_V1`]; the receipt's §3.2 kind code
/// (`0x0046`) and its 16 raw bytes; the binding's kind code (`0x0043`) and its 16 raw bytes; `hook` (u16, never 0);
/// `evidence` as [`EvidenceState::code`]; `expires_at_ms` as a presence byte (0 or 1) and a u64 that is 0 when absent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ReceiptRef {
    /// The receipt.
    pub receipt: ReceiptId,
    /// The binding that answered.
    pub binding: BindingId,
    /// The hook it answered (SEAM-16 §3.9 code).
    pub hook: u16,
    /// The evidence it established, as the decision counted it.
    pub evidence: EvidenceState,
    /// Its expiry, Unix ms; `None` when the receipt carried none.
    pub expires_at_ms: Option<u64>,
}

/// Why bytes are not a v1 [`ReceiptRef`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReceiptRefError {
    /// Not exactly [`RECEIPT_REF_V1_LEN`] bytes.
    Length,
    /// A version byte other than [`RECEIPT_REF_V1`].
    Version,
    /// An ID carries another kind's code.
    IdKind,
    /// An all-zero ID.
    InvalidId,
    /// Hook code 0.
    Hook,
    /// An evidence code outside 1..6.
    Evidence,
    /// A presence byte other than 0 or 1, or an absent expiry with non-zero bytes.
    Expiry,
}

impl fmt::Display for ReceiptRefError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Length => "receipt ref: not 49 bytes",
            Self::Version => "receipt ref: unknown version",
            Self::IdKind => "receipt ref: wrong ID kind",
            Self::InvalidId => "receipt ref: all-zero ID",
            Self::Hook => "receipt ref: hook code 0",
            Self::Evidence => "receipt ref: unknown evidence code",
            Self::Expiry => "receipt ref: malformed expiry",
        })
    }
}

impl std::error::Error for ReceiptRefError {}

/// One kind-coded ID at `b[at..at + 18]`: the §3.2 kind code, then the ID's 16 raw bytes (its SEAM-02 binary form).
fn id_at<K: IdKind>(
    b: &[u8; RECEIPT_REF_V1_LEN],
    at: usize,
) -> Result<TypedId<K>, ReceiptRefError> {
    if u16::from_be_bytes([b[at], b[at + 1]]) != K::KIND_CODE {
        return Err(ReceiptRefError::IdKind);
    }
    let mut raw = [0u8; 16];
    raw.copy_from_slice(&b[at + 2..at + 18]);
    TypedId::from_bytes(raw).map_err(|_| ReceiptRefError::InvalidId)
}

impl ReceiptRef {
    /// The v1 bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(RECEIPT_REF_V1_LEN);
        out.push(RECEIPT_REF_V1);
        out.extend_from_slice(&ReceiptKind::KIND_CODE.to_be_bytes());
        out.extend_from_slice(self.receipt.as_bytes());
        out.extend_from_slice(&BindingKind::KIND_CODE.to_be_bytes());
        out.extend_from_slice(self.binding.as_bytes());
        out.extend_from_slice(&self.hook.to_be_bytes());
        out.push(self.evidence.code());
        out.push(u8::from(self.expires_at_ms.is_some()));
        out.extend_from_slice(&self.expires_at_ms.unwrap_or(0).to_be_bytes());
        out
    }

    /// Decodes v1 bytes, strictly: the exact length, the known version, both kind codes, non-zero IDs, a non-zero
    /// hook, a known evidence code and a canonical expiry.
    ///
    /// # Errors
    /// The first [`ReceiptRefError`] found.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ReceiptRefError> {
        let b: &[u8; RECEIPT_REF_V1_LEN] = bytes.try_into().map_err(|_| ReceiptRefError::Length)?;
        if b[0] != RECEIPT_REF_V1 {
            return Err(ReceiptRefError::Version);
        }
        let receipt = id_at::<ReceiptKind>(b, 1)?;
        let binding = id_at::<BindingKind>(b, 19)?;
        let hook = u16::from_be_bytes([b[37], b[38]]);
        if hook == 0 {
            return Err(ReceiptRefError::Hook);
        }
        let evidence = EvidenceState::from_code(b[39]).ok_or(ReceiptRefError::Evidence)?;
        let mut t = [0u8; 8];
        t.copy_from_slice(&b[41..49]);
        let t = u64::from_be_bytes(t);
        let expires_at_ms = match (b[40], t) {
            (0, 0) => None,
            (1, t) => Some(t),
            _ => return Err(ReceiptRefError::Expiry),
        };
        Ok(Self {
            receipt,
            binding,
            hook,
            evidence,
            expires_at_ms,
        })
    }
}
