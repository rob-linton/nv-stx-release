//! The provider C ABI v1 export of this engine as the contract family `nv-stx.ec.v1` (S4.12; the XO's ruling of
//! 12 November 2026 under SEAM-16 OD-EXT-03 interim (b)), compiled only with feature `cabi-export`.
//!
//! The library is built on its own (`cargo rustc -p nv-stx-cp-012-ec --lib --features cabi-export --crate-type
//! cdylib`) and loaded in-process by nv-stx-storage through the C ABI loader, which pins this family and the library's
//! sha256 (`nv_stx_extension::providers::ec`); no core crate links this crate. The request layout and ops are the
//! header's (`schemas/ffi/ext-provider-abi.v1.h`, "nv-stx.ec.v1"). The one scheme exported is the software Cauchy
//! code [`CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL`] v1 (0x8001; registered, SEAM-04 owner ruling 21 Nov; pinned by
//! `tests/ct_pf_ec_8001_kat.rs`). It is always the software engine: no DOCA engine is reachable through this export.
//!
//! SEAM-01 INV-WS-05: this is the crate's one allowlisted unsafe module (`schemas/workspace/unsafe-allowlist.toml`),
//! for the `export_provider!` expansion only (`#[unsafe(no_mangle)]` and the one forwarding `unsafe` block, whose
//! `// SAFETY:` comment is the shim's). The code below is safe Rust.

use std::sync::{Mutex, PoisonError};

use nv_stx_provider_abi::abi::{
    self, EC_FAMILY, EC_FAMILY_MAJOR, EC_FAMILY_MINOR, EC_OP_ENCODE, EC_OP_QUERY,
    EC_OP_RECONSTRUCT, EcReqV1, Status,
};
use nv_stx_provider_abi::{CAbiProvider, Submitted};

use crate::{
    CODING_MATRIX_VERSION_CAUCHY_PROVISIONAL, CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL, EcError,
    Field, Kernel, ParityMatrix, Reconstruction, SoftwareEngine,
};

/// The `describe` text naming `$kernel`: the S4.12 text (its scheme note reworded to "registered" by S4e-1, the
/// SEAM-04 owner's ruling of 21 November 2026), then `; kernel=` and the kernel's name.
macro_rules! describe_text {
    ($kernel:literal) => {
        concat!(
            "CP-012 software erasure coding: coding_scheme 0x8001 matrix 1 ",
            "(registered, SEAM-04 owner ruling 21 Nov)",
            "; kernel=",
            $kernel
        )
    };
}

/// The exported provider: the software engine with the 0x8001 v1 Cauchy matrix of each batch's `k + m`, the last
/// one kept so a steady shape builds no matrix per batch.
pub struct CabiEc {
    matrix: Mutex<Option<ParityMatrix>>,
}

/// The status a refused batch returns. A refusal holds no buffer (the host gets them back).
fn status(e: EcError) -> Status {
    match e {
        EcError::Unavailable(_) => abi::NVSTX_E_UNSUPPORTED,
        EcError::FragmentTooLarge(_) => abi::NVSTX_E_LIMIT_EXCEEDED,
        _ => abi::NVSTX_E_INVALID_ARGUMENT,
    }
}

impl CabiEc {
    /// The Cauchy matrix of `k + m`, from the cache when it is the last shape asked for.
    fn matrix(&self, k: u8, m: u8) -> Result<ParityMatrix, Status> {
        let mut cached = self.matrix.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(mx) = cached.as_ref().filter(|mx| mx.k() == k && mx.m() == m) {
            return Ok(mx.clone());
        }
        let mx = ParityMatrix::cauchy(Field::Gf256Poly11D, k, m).map_err(status)?;
        *cached = Some(mx.clone());
        Ok(mx)
    }

    /// One batch of `req` over the fragments `frags` (the batch's inputs after the request) into `outputs`; the bytes
    /// written.
    fn run(
        &self,
        req: &EcReqV1,
        frags: &[&[u8]],
        outputs: &mut [&mut [u8]],
    ) -> Result<u32, Status> {
        let (k, m) = (req.k, req.m);
        let n = usize::from(k) + usize::from(m);
        if k == 0 || m == 0 || n > abi::EC_MAX_FRAGMENTS {
            return Err(abi::NVSTX_E_INVALID_ARGUMENT);
        }
        // SEAM-16 INV-EXT-39: a provider of another scheme refuses the batch, never answers with its own bytes
        if (req.coding_scheme, req.coding_matrix_version)
            != (
                CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL,
                CODING_MATRIX_VERSION_CAUCHY_PROVISIONAL,
            )
        {
            return Err(abi::NVSTX_E_UNSUPPORTED);
        }
        let len = usize::try_from(req.fragment_len).map_err(|_| abi::NVSTX_E_LIMIT_EXCEEDED)?;
        if len == 0
            || frags.iter().any(|f| f.len() != len)
            || outputs.iter().any(|o| o.len() != len)
        {
            return Err(abi::NVSTX_E_INVALID_ARGUMENT);
        }
        let out_len = u32::try_from(len.saturating_mul(outputs.len()))
            .map_err(|_| abi::NVSTX_E_LIMIT_EXCEEDED)?;
        let mx = self.matrix(k, m)?;
        match req.op {
            EC_OP_ENCODE => {
                if req.present != 0 || frags.len() != usize::from(k) {
                    return Err(abi::NVSTX_E_INVALID_ARGUMENT);
                }
                SoftwareEngine
                    .encode_into(&mx, frags, outputs)
                    .map_err(status)?;
            }
            EC_OP_RECONSTRUCT => {
                if (n < 64 && req.present >> n != 0)
                    || req.present.count_ones() as usize != frags.len()
                    || frags.len() < usize::from(k)
                {
                    return Err(abi::NVSTX_E_INVALID_ARGUMENT);
                }
                let mut given = frags.iter();
                let slots: Vec<Option<&[u8]>> = (0..n)
                    .map(|i| {
                        (req.present >> i & 1 == 1)
                            .then(|| given.next().copied())
                            .flatten()
                    })
                    .collect();
                match SoftwareEngine
                    .reconstruct_into(&mx, &slots, outputs)
                    .map_err(status)?
                {
                    Reconstruction::Rebuilt => {}
                    // every data fragment was given: the outputs are those fragments
                    Reconstruction::DataPresent => {
                        if outputs.len() != usize::from(k) {
                            return Err(abi::NVSTX_E_INVALID_ARGUMENT);
                        }
                        for (o, s) in outputs.iter_mut().zip(&slots) {
                            o.copy_from_slice(s.ok_or(abi::NVSTX_E_INTERNAL)?);
                        }
                    }
                }
            }
            _ => return Err(abi::NVSTX_E_INVALID_ARGUMENT),
        }
        Ok(out_len)
    }
}

impl CAbiProvider for CabiEc {
    const FAMILY: &'static str = EC_FAMILY;
    const FAMILY_MAJOR: u16 = EC_FAMILY_MAJOR;
    const FAMILY_MINOR: u16 = EC_FAMILY_MINOR;

    /// The S4.12 text, unchanged, then `; kernel=<name>`: the [`Kernel::active`] kernel this library's engine runs
    /// (`Kernel::name`), so the host's load log names it (the cp-012 SIMD A/B's attribution, 22 November 2026).
    fn describe() -> &'static [u8] {
        match Kernel::active() {
            Kernel::Scalar => describe_text!("scalar"),
            Kernel::Gfni512 => describe_text!("gfni512"),
            Kernel::Gfni256 => describe_text!("gfni256"),
            Kernel::Avx2 => describe_text!("avx2"),
            Kernel::Neon => describe_text!("neon"),
        }
        .as_bytes()
    }

    fn init(cfg: &[u8]) -> Result<Self, Status> {
        // the family takes no configuration
        if !cfg.is_empty() {
            return Err(abi::NVSTX_E_INVALID_ARGUMENT);
        }
        Ok(CabiEc {
            matrix: Mutex::new(None),
        })
    }

    fn submit(
        &self,
        _op_id: u64,
        inputs: &[&[u8]],
        outputs: &mut [&mut [u8]],
    ) -> Result<Submitted, Status> {
        let Some((head, frags)) = inputs.split_first() else {
            return Err(abi::NVSTX_E_INVALID_ARGUMENT);
        };
        let req = EcReqV1::from_bytes(head).ok_or(abi::NVSTX_E_INVALID_ARGUMENT)?;
        let out_len = if req.op == EC_OP_QUERY {
            let quiet = req.k == 0
                && req.m == 0
                && req.present == 0
                && req.fragment_len == 0
                && req.coding_scheme == 0
                && req.coding_matrix_version == 0;
            let [out] = outputs else {
                return Err(abi::NVSTX_E_INVALID_ARGUMENT);
            };
            if !quiet || !frags.is_empty() || out.len() < 4 {
                return Err(abi::NVSTX_E_INVALID_ARGUMENT);
            }
            out[..2].copy_from_slice(&CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL.to_le_bytes());
            out[2..4].copy_from_slice(&CODING_MATRIX_VERSION_CAUCHY_PROVISIONAL.to_le_bytes());
            4
        } else {
            self.run(&req, frags, outputs)?
        };
        Ok(Submitted::Completed {
            status: abi::NVSTX_OK,
            out_len,
        })
    }
}

nv_stx_provider_abi::export_provider!(CabiEc);
