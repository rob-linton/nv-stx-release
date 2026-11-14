//! `nv-stx-cp-011-crypto-at-rest`: CP-011, encryption at rest (SEAM-16 §3.20.1 `CryptoProvider`, §3.32 split).
//!
//! The record-level AES-256-GCM engine of D35 item 3. The **software engine** runs on aws-lc-rs on every node, generic
//! host or BlueField, and is the SEAM-16 M0 baseline (OD-EXT-25 (a)). A **DOCA engine** is selected only explicitly
//! and, until SEAM-10's DOCA AES-GCM backend is qualified (OD-FFI-05), selecting it fails closed: it never falls back
//! to the software engine (SEAM-16 §3.32, XO ruling R-J). Its dependency, `nv-stx-nvidia`, exists only with Cargo
//! feature `doca` (OD-EXT-31 (a)), so a generic-host build carries no NVIDIA crate.
//!
//! The unit both engines exchange is the SEAM-04 record: the payload is the ciphertext without the tag
//! (`stored_length`), and the nonce and tag travel in the `AEAD_PARAMS` (0x0003) value `nonce[12] tag[16]
//! reserved[4]`. The AAD is SEAM-04 §3.11; the caller builds it (SEAM-15's PUT sequence: `seal_once(dek, nonce, AAD,
//! payload)`), and this crate treats it as opaque bytes. AES-GCM is deterministic for (key, nonce, AAD, plaintext),
//! so "each engine reads the other's records" is proven by both engines matching one set of independent golden vectors
//! (`schemas/records/fixtures/ext/cp-011/`, written by `tools/fixture-ref/cp011_ref.py`).
//!
//! Keys: this crate defines no DEK container. The DEK reaches the software engine as aws-lc-rs's own `UnboundKey`,
//! built by SEAM-15's `expose_to` sink, so CP-011 never holds raw key bytes; `seal` consumes the key, one record per
//! key (SEAM-15 INV-KEY-13). Nonces come from the caller (SEAM-15 §3.8). Not claimed: INV-KEY-12 (secret material
//! only in locked, non-dumpable memory) for the expanded key schedule that aws-lc-rs keeps inside `UnboundKey` and
//! `LessSafeKey` in its own heap, outside SEAM-15's locked arena. That is SEAM-15 OD-KEY-23 (proposed by its owner,
//! not yet decided; recommended default: process-level mitigations), and it applies to SEAM-15's aws-lc-rs wrapper
//! too; this crate follows the decision rather than defining its own rule.
//!
//! Not yet here: the `CryptoProvider` trait with `Batch`, `TransformContext` and `LeasedKey` (SEAM-16 §3.20.1), which
//! wraps this engine, and the DOCA engine itself (SEAM-10).
#![forbid(unsafe_code)]

// SEAM-01 OD-WS-04: declared link-mode "cdylib" (default (b)); the export shim crate nv-stx-provider-abi is
// created only when SEAM-16 OD-EXT-03 selects cdylib. Until then the one service edge is nv-stx-storage's optional
// `provider-cp-011` feature (WP-M0-20 4c slice 2b), off in `default` and `generic`, which links this crate as an rlib.

use std::fmt;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};

// The DOCA engine's crate, linked only with feature `doca`; nothing calls it until the engine exists (SEAM-10).
#[cfg(feature = "doca")]
use nv_stx_nvidia as _;

/// AES-GCM nonce length (SEAM-04 `AEAD_PARAMS`: 96-bit nonce).
pub const NONCE_LEN: usize = 12;
/// AES-GCM tag length (SEAM-04 `AEAD_PARAMS`: 128-bit tag).
pub const TAG_LEN: usize = 16;
/// Length of the SEAM-04 `AEAD_PARAMS` (0x0003) TLV value.
pub const AEAD_PARAMS_LEN: usize = 32;
/// The AAD bound both engines accept: 1 to 1024 bytes, the DOCA shim's `max_aad_len` (SEAM-10). A SEAM-04 §3.11
/// record AAD is 110 fixed bytes plus its IN_AAD TLVs, far below it; the bound keeps the two engines' inputs equal,
/// so a record one engine seals is never one the other must refuse.
pub const MAX_AAD_LEN: usize = 1024;

/// Which engine a provider profile selects. Selection is always explicit (SEAM-16 §3.32).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngineChoice {
    /// aws-lc-rs AES-256-GCM on the CPU cores, on any node.
    Software,
    /// DOCA AES-GCM on a BlueField (SEAM-10 `DOCA_AES_GCM`).
    Doca,
}

/// Why an engine operation failed. Every failure is explicit; nothing falls back to plaintext, raw or another engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EngineError {
    /// The selected engine is not available in this build or on this node. The provider surfaces it as SEAM-16
    /// `EXT_PROVIDER_UNAVAILABLE` (§3.32 R-J; the code is registered when the provider wiring first raises it).
    Unavailable(EngineChoice),
    /// The key is not an AES-256-GCM key.
    KeyAlgorithm,
    /// The AAD is empty or longer than [`MAX_AAD_LEN`].
    AadLength(usize),
    /// An `AEAD_PARAMS` value is not 32 bytes or has a non-zero reserved byte (SEAM-04 0x0003).
    AeadParamsMalformed,
    /// aws-lc-rs refused to seal.
    Seal,
    /// Authentication failed: the ciphertext, tag, nonce, AAD or key does not match. No plaintext is returned.
    Open,
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EngineError::Unavailable(e) => write!(f, "the {e:?} CP-011 engine is not available"),
            EngineError::KeyAlgorithm => write!(f, "the key is not an AES-256-GCM key"),
            EngineError::AadLength(n) => {
                write!(f, "AAD length {n} is outside 1..={MAX_AAD_LEN}")
            }
            EngineError::AeadParamsMalformed => write!(f, "malformed AEAD_PARAMS value"),
            EngineError::Seal => write!(f, "AES-256-GCM seal failed"),
            EngineError::Open => write!(f, "AES-256-GCM authentication failed"),
        }
    }
}

impl std::error::Error for EngineError {}

/// The SEAM-04 `AEAD_PARAMS` (0x0003) value: `nonce[12] tag[16] reserved[4]`, reserved bytes zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AeadParams {
    /// The record's nonce.
    pub nonce: [u8; NONCE_LEN],
    /// The record's tag.
    pub tag: [u8; TAG_LEN],
}

impl AeadParams {
    /// The 32-byte TLV value, reserved bytes zero.
    pub fn encode(&self) -> [u8; AEAD_PARAMS_LEN] {
        let mut v = [0u8; AEAD_PARAMS_LEN];
        v[..NONCE_LEN].copy_from_slice(&self.nonce);
        v[NONCE_LEN..NONCE_LEN + TAG_LEN].copy_from_slice(&self.tag);
        v
    }

    /// Decodes a TLV value. A wrong length or a non-zero reserved byte is refused, never ignored.
    pub fn decode(value: &[u8]) -> Result<Self, EngineError> {
        if value.len() != AEAD_PARAMS_LEN || value[NONCE_LEN + TAG_LEN..].iter().any(|b| *b != 0) {
            return Err(EngineError::AeadParamsMalformed);
        }
        let mut nonce = [0u8; NONCE_LEN];
        let mut tag = [0u8; TAG_LEN];
        nonce.copy_from_slice(&value[..NONCE_LEN]);
        tag.copy_from_slice(&value[NONCE_LEN..NONCE_LEN + TAG_LEN]);
        Ok(AeadParams { nonce, tag })
    }
}

fn check_aad(aad: &[u8]) -> Result<(), EngineError> {
    if aad.is_empty() || aad.len() > MAX_AAD_LEN {
        return Err(EngineError::AadLength(aad.len()));
    }
    Ok(())
}

/// The software AES-256-GCM engine (aws-lc-rs).
///
/// It holds no state and no per-object registration: a caller selects it once per plan and calls it per record or per
/// batch (SEAM-16 INV-EXT-41). The in-place calls ([`SoftwareEngine::seal_in_place`], [`SoftwareEngine::open_in_place`])
/// work in the caller's buffer and make no copy. The only per-record setup is the key schedule of the record's own DEK
/// (SEAM-15 INV-KEY-13), which the provider-cost benchmark reports as its own row.
#[derive(Clone, Copy, Debug, Default)]
pub struct SoftwareEngine;

impl SoftwareEngine {
    /// Seals one record payload. The key is consumed: one key seals exactly one record (SEAM-15 INV-KEY-13). Returns
    /// the ciphertext, the same length as `plaintext`, and the `AEAD_PARAMS` carrying `nonce` and the tag.
    pub fn seal(
        &self,
        key: UnboundKey,
        nonce: [u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, AeadParams), EngineError> {
        // SEAM-15 INV-KEY-13: the key is taken by value and dropped after this one record.
        if key.algorithm() != &AES_256_GCM {
            return Err(EngineError::KeyAlgorithm);
        }
        check_aad(aad)?;
        let mut buf = plaintext.to_vec();
        let params = self.seal_in_place(key, nonce, aad, &mut buf)?;
        Ok((buf, params))
    }

    /// Seals one record payload in place: `buf` holds the plaintext on entry and the ciphertext (the same length) on
    /// success; no copy is made. The key is consumed: one key seals exactly one record (SEAM-15 INV-KEY-13). On a
    /// failure `buf` is zeroed and must not be stored.
    pub fn seal_in_place(
        &self,
        key: UnboundKey,
        nonce: [u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<AeadParams, EngineError> {
        // SEAM-15 INV-KEY-13: the key is taken by value and dropped after this one record.
        if key.algorithm() != &AES_256_GCM {
            return Err(EngineError::KeyAlgorithm);
        }
        check_aad(aad)?;
        let key = LessSafeKey::new(key);
        let Ok(tag) = key.seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            buf,
        ) else {
            buf.fill(0);
            return Err(EngineError::Seal);
        };
        let mut t = [0u8; TAG_LEN];
        t.copy_from_slice(tag.as_ref());
        Ok(AeadParams { nonce, tag: t })
    }

    /// Opens one record payload. Plaintext is returned only after the tag verifies; any mismatch is
    /// [`EngineError::Open`] with no bytes.
    pub fn open(
        &self,
        key: &LessSafeKey,
        params: &AeadParams,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, EngineError> {
        if key.algorithm() != &AES_256_GCM {
            return Err(EngineError::KeyAlgorithm);
        }
        check_aad(aad)?;
        let mut buf = ciphertext.to_vec();
        self.open_in_place(key, params, aad, &mut buf)?;
        Ok(buf)
    }

    /// Opens one record payload in place: `buf` holds the ciphertext on entry and the plaintext on success; no copy is
    /// made. The tag is verified before success is returned. On any failure `buf` is zeroed (aws-lc-rs leaves it
    /// "overwritten in an unspecified way"), so no unauthenticated plaintext survives in the caller's buffer.
    pub fn open_in_place(
        &self,
        key: &LessSafeKey,
        params: &AeadParams,
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<(), EngineError> {
        if key.algorithm() != &AES_256_GCM {
            return Err(EngineError::KeyAlgorithm);
        }
        check_aad(aad)?;
        // SEAM-15 INV-KEY-28: decrypted bytes leave only after AEAD verification; a failure leaves zeros, not plaintext
        if key
            .open_in_place_separate_tag(
                Nonce::assume_unique_for_key(params.nonce),
                Aad::from(aad),
                &params.tag,
                buf,
            )
            .is_err()
        {
            buf.fill(0);
            return Err(EngineError::Open);
        }
        Ok(())
    }
}

/// An engine a profile selected.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum Engine {
    /// The software engine.
    Software(SoftwareEngine),
}

impl Engine {
    /// The choice this engine was selected by.
    pub fn choice(&self) -> EngineChoice {
        match self {
            Engine::Software(_) => EngineChoice::Software,
        }
    }

    /// Seals one record payload with the selected engine: the same contract as [`SoftwareEngine::seal`]. Every engine
    /// must give byte-identical output for the same key, nonce, AAD and plaintext (SEAM-16 §3.32 R-J).
    pub fn seal(
        &self,
        key: UnboundKey,
        nonce: [u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, AeadParams), EngineError> {
        match self {
            Engine::Software(e) => e.seal(key, nonce, aad, plaintext),
        }
    }

    /// Opens one record payload with the selected engine: the same contract as [`SoftwareEngine::open`]. Every engine
    /// opens every other engine's records (SEAM-16 §3.32 R-J).
    pub fn open(
        &self,
        key: &LessSafeKey,
        params: &AeadParams,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, EngineError> {
        match self {
            Engine::Software(e) => e.open(key, params, aad, ciphertext),
        }
    }

    /// [`SoftwareEngine::seal_in_place`]'s contract on the selected engine.
    pub fn seal_in_place(
        &self,
        key: UnboundKey,
        nonce: [u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<AeadParams, EngineError> {
        match self {
            Engine::Software(e) => e.seal_in_place(key, nonce, aad, buf),
        }
    }

    /// [`SoftwareEngine::open_in_place`]'s contract on the selected engine.
    pub fn open_in_place(
        &self,
        key: &LessSafeKey,
        params: &AeadParams,
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<(), EngineError> {
        match self {
            Engine::Software(e) => e.open_in_place(key, params, aad, buf),
        }
    }
}

/// Selects the engine a provider profile names. `Doca` is refused in every build of this version: without feature
/// `doca` the engine is not compiled in, and with it SEAM-10's DOCA AES-GCM backend is not yet qualified. A refusal is
/// never answered with the software engine.
pub fn select_engine(choice: EngineChoice) -> Result<Engine, EngineError> {
    match choice {
        EngineChoice::Software => Ok(Engine::Software(SoftwareEngine)),
        // SEAM-16 INV-EXT-39: a selected engine that is missing fails explicitly, never a silent switch (R-J)
        EngineChoice::Doca => Err(EngineError::Unavailable(EngineChoice::Doca)),
    }
}
