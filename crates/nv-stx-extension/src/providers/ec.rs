//! The host side of the contract family `nv-stx.ec.v1` (S4.12; the XO's ruling of 12 November 2026 under OD-EXT-03
//! interim (b)): erasure coding by a provider library loaded through the C ABI loader ([`super::cabi`]), over the
//! caller's lent buffers (SEAM-16 0.20 §3.19.4: no staging copy, `run_batch_lent` only).
//!
//! The family is pinned here, never chosen by a caller: [`EcModule::load`] loads only a library that declares
//! [`EC_FAMILY`], so an artifact that reaches the loader through this module can load nothing else (CT-EXT-95's family
//! half; check-layers reads [`EC_FAMILY`] and refuses an artifact that names the loader directly). The request layout,
//! ops and completion record are the header's (`schemas/ffi/ext-provider-abi.v1.h`, "nv-stx.ec.v1").
//!
//! The provider shim is synchronous and a module runs one batch at a time (`&mut self`), so an [`EcModule`] holds a few
//! instances of the one library (each its own provider context from `init`) and runs a call on whichever is free.

use std::fmt;
use std::fs::File;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::Duration;

use nv_stx_provider_abi::abi::{self, EcReqV1};

use super::cabi::{CAbiModule, LentBatch, LentError};

/// The loader's refusal, re-exported so a caller of this module never names the loader module itself.
pub use super::cabi::CAbiError;

/// The one family this module loads: `NVSTX_PROVIDER_EC_FAMILY`. check-layers (CT-EXT-95) compares it with its
/// allow-list's family.
pub const EC_FAMILY: &str = "nv-stx.ec.v1";

/// How long one batch may take before the loader cancels it (and, after its grace, fail-stops the instance). The shim
/// completes a batch inside `submit_batch`, so this bounds only a provider that never completes.
pub const EC_BATCH_TIMEOUT: Duration = Duration::from_secs(30);

/// The most instances one [`EcModule`] holds.
pub const MAX_INSTANCES: usize = 16;

/// Buffers lent to one call and given back with its result: the fragments it reads (`inputs`) and the ones it writes
/// (`outputs`). Its `Debug` shows counts and byte totals, never a payload byte (SEAM-18 INV-TEL-07).
#[derive(Default)]
pub struct EcBufs {
    /// The fragments the provider reads.
    pub inputs: Vec<Box<[u8]>>,
    /// The fragments the provider writes.
    pub outputs: Vec<Box<[u8]>>,
}

impl fmt::Debug for EcBufs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let total = |b: &[Box<[u8]>]| b.iter().map(|x| x.len() as u64).sum::<u64>();
        write!(
            f,
            "EcBufs {{ inputs: {} / {} bytes, outputs: {} / {} bytes }}",
            self.inputs.len(),
            total(&self.inputs),
            self.outputs.len(),
            total(&self.outputs)
        )
    }
}

/// Why a call failed, and its buffers when the provider holds none of them (`None` only after a fail-stop, when they
/// are leaked because the provider may still hold them, §3.19.4).
#[derive(Debug)]
pub struct EcError {
    /// The failure (every variant is fail-closed; nothing falls back to another coder).
    pub error: CAbiError,
    /// The call's buffers, when they came back.
    pub returned: Option<EcBufs>,
}

impl fmt::Display for EcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "nv-stx.ec.v1: {}", self.error)
    }
}

impl std::error::Error for EcError {}

/// One loaded instance and its reusable request buffer.
struct Slot {
    module: CAbiModule,
    req: Option<Box<[u8]>>,
}

/// An `nv-stx.ec.v1` provider library, loaded and initialised, with the scheme its query reported.
pub struct EcModule {
    slots: Vec<Mutex<Slot>>,
    scheme: (u16, u16),
    next: AtomicUsize,
}

impl fmt::Debug for EcModule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcModule")
            .field("instances", &self.slots.len())
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}

/// The common fragment length of a call's buffers, checked against the op's shape before anything is lent: `k` and
/// `m` at least 1 and `k + m` at most [`abi::EC_MAX_FRAGMENTS`]; `present` (reconstruct) naming only members `0..k + m`,
/// as many as the inputs and at least `k`; every buffer of one non-zero length.
///
/// # Errors
/// The rule the call breaks.
pub fn call_shape(
    op: u32,
    k: u8,
    m: u8,
    present: u64,
    inputs: &[Box<[u8]>],
    outputs: &[Box<[u8]>],
) -> Result<u64, &'static str> {
    let n = usize::from(k) + usize::from(m);
    if k == 0 || m == 0 || n > abi::EC_MAX_FRAGMENTS {
        return Err("k and m must be at least 1 and k + m at most 64");
    }
    let (want_in, want_out) = match op {
        abi::EC_OP_ENCODE => {
            if present != 0 {
                return Err("an encode names no present set");
            }
            (usize::from(k), usize::from(m))
        }
        abi::EC_OP_RECONSTRUCT => {
            if n < 64 && present >> n != 0 {
                return Err("present names a fragment beyond k + m");
            }
            let count = present.count_ones() as usize;
            if count < usize::from(k) {
                return Err("fewer than k fragments are present");
            }
            (count, usize::from(k))
        }
        _ => return Err("not an encode or a reconstruct"),
    };
    if inputs.len() != want_in || outputs.len() != want_out {
        return Err("the buffer counts are not the op's");
    }
    let len = inputs.first().map_or(0, |b| b.len());
    if len == 0 || inputs.iter().chain(outputs).any(|b| b.len() != len) {
        return Err("the fragments are not of one non-zero length");
    }
    u64::try_from(len).map_err(|_| "fragment length")
}

impl EcModule {
    /// Loads the provider library open on `file`, whose bytes must hash to `admitted` (SEAM-16 INV-EXT-42) and whose
    /// table must declare [`EC_FAMILY`] at major 1, as `instances` instances (1 to [`MAX_INSTANCES`]), and asks it for
    /// its scheme.
    ///
    /// # Errors
    /// The loader's refusal ([`CAbiError::DigestMismatch`], [`CAbiError::Family`] for any other family, ...), or the
    /// query's.
    pub fn load(file: &File, admitted: &[u8; 32], instances: usize) -> Result<Self, CAbiError> {
        let n = instances.clamp(1, MAX_INSTANCES);
        let mut slots = Vec::with_capacity(n);
        for _ in 0..n {
            // SEAM-16 INV-EXT-42: the family is this module's, never the caller's: a library of any other family is
            // refused before its init runs
            let module = CAbiModule::load(file, admitted, EC_FAMILY, &[])?;
            if module.family_version().0 != abi::EC_FAMILY_MAJOR {
                return Err(CAbiError::Family(format!(
                    "`{EC_FAMILY}` major {}, this host speaks {}",
                    module.family_version().0,
                    abi::EC_FAMILY_MAJOR
                )));
            }
            slots.push(Mutex::new(Slot { module, req: None }));
        }
        let mut this = EcModule {
            slots,
            scheme: (0, 0),
            next: AtomicUsize::new(0),
        };
        this.scheme = this.query()?;
        Ok(this)
    }

    /// `(coding_scheme, coding_matrix_version)` the provider computes, as its query reported it at load.
    pub fn scheme(&self) -> (u16, u16) {
        self.scheme
    }

    /// The instances this module runs calls on.
    pub fn instances(&self) -> usize {
        self.slots.len()
    }

    /// The library's `describe` text (CP-012 names its active kernel there), read through a free instance; `None`
    /// when it cannot be read ([`CAbiModule::describe`]). Information for the load log only: nothing decides on it.
    pub fn describe(&self) -> Option<String> {
        self.slot().module.describe()
    }

    fn query(&self) -> Result<(u16, u16), CAbiError> {
        let mut slot = self.slot();
        let out = vec![vec![0u8; 4].into_boxed_slice()];
        let back = run(
            &mut slot,
            EcReqV1::new(abi::EC_OP_QUERY),
            Vec::new(),
            out,
            4,
        )
        .map_err(|e| e.error)?;
        let b = back
            .outputs
            .first()
            .ok_or(CAbiError::Provider(abi::NVSTX_E_INTERNAL))?;
        let (Some(s), Some(v)) = (b.get(0..2), b.get(2..4)) else {
            return Err(CAbiError::Provider(abi::NVSTX_E_INTERNAL));
        };
        Ok((
            u16::from_le_bytes([s[0], s[1]]),
            u16::from_le_bytes([v[0], v[1]]),
        ))
    }

    /// The `m` parity fragments of the `k` data fragments `data`, written into `parity` (`m` buffers of the data's
    /// length), both lent to the provider and given back.
    ///
    /// # Errors
    /// A shape this family does not take (refused before anything is lent, buffers returned), or the provider's
    /// refusal or fail-stop.
    pub fn encode(
        &self,
        k: u8,
        m: u8,
        data: Vec<Box<[u8]>>,
        parity: Vec<Box<[u8]>>,
    ) -> Result<EcBufs, EcError> {
        self.call(abi::EC_OP_ENCODE, k, m, 0, data, parity)
    }

    /// The `k` data fragments rebuilt from `fragments`, the members `present` names (bit `i` = member `i`, ascending,
    /// at least `k`), written into `out` (`k` buffers of the fragments' length), all lent and given back.
    ///
    /// # Errors
    /// As [`EcModule::encode`].
    pub fn reconstruct(
        &self,
        k: u8,
        m: u8,
        present: u64,
        fragments: Vec<Box<[u8]>>,
        out: Vec<Box<[u8]>>,
    ) -> Result<EcBufs, EcError> {
        self.call(abi::EC_OP_RECONSTRUCT, k, m, present, fragments, out)
    }

    fn call(
        &self,
        op: u32,
        k: u8,
        m: u8,
        present: u64,
        inputs: Vec<Box<[u8]>>,
        outputs: Vec<Box<[u8]>>,
    ) -> Result<EcBufs, EcError> {
        let len = match call_shape(op, k, m, present, &inputs, &outputs) {
            Ok(len) => len,
            Err(_) => {
                return Err(EcError {
                    error: CAbiError::Provider(abi::NVSTX_E_INVALID_ARGUMENT),
                    returned: Some(EcBufs { inputs, outputs }),
                });
            }
        };
        let mut req = EcReqV1::new(op);
        req.coding_scheme = self.scheme.0;
        req.coding_matrix_version = self.scheme.1;
        req.k = k;
        req.m = m;
        req.present = present;
        req.fragment_len = len;
        let want = len.saturating_mul(outputs.len() as u64);
        run(&mut self.slot(), req, inputs, outputs, want)
    }

    /// A free instance, or the next one in turn when all are busy.
    fn slot(&self) -> MutexGuard<'_, Slot> {
        let n = self.slots.len();
        let start = self.next.fetch_add(1, Ordering::Relaxed) % n;
        for i in 0..n {
            if let Some(s) = self.slots.get((start + i) % n) {
                match s.try_lock() {
                    Ok(g) => return g,
                    // a slot's state is the module's own atomics and the request buffer, consistent after any panic
                    Err(TryLockError::Poisoned(p)) => return p.into_inner(),
                    Err(TryLockError::WouldBlock) => {}
                }
            }
        }
        // `start < n` and `load` holds at least one slot
        self.slots[start]
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// Runs one batch on `slot`: the request first, then `inputs`, lent with `outputs`; the completion's `out_len` must be
/// `want`.
fn run(
    slot: &mut Slot,
    req: EcReqV1,
    mut inputs: Vec<Box<[u8]>>,
    outputs: Vec<Box<[u8]>>,
    want: u64,
) -> Result<EcBufs, EcError> {
    let mut head = slot
        .req
        .take()
        .unwrap_or_else(|| vec![0u8; abi::EC_REQ_SIZE as usize].into_boxed_slice());
    head.copy_from_slice(&req.to_bytes());
    inputs.insert(0, head);
    // The data path lends its buffers, never the copying dispatch (SEAM-16 0.21, §3.19.4; CT-EXT-97)
    match slot
        .module
        .run_batch_lent(LentBatch { inputs, outputs }, EC_BATCH_TIMEOUT)
    {
        Ok((mut back, out_len)) => {
            if !back.inputs.is_empty() {
                slot.req = Some(back.inputs.remove(0));
            }
            let bufs = EcBufs {
                inputs: back.inputs,
                outputs: back.outputs,
            };
            if u64::from(out_len) != want {
                // the completion arrived, so nothing is outstanding; a short or long count is a provider defect
                return Err(EcError {
                    error: CAbiError::Provider(abi::NVSTX_E_INTERNAL),
                    returned: Some(bufs),
                });
            }
            Ok(bufs)
        }
        Err(LentError { error, returned }) => {
            let returned = returned.map(|mut b| {
                if !b.inputs.is_empty() {
                    slot.req = Some(b.inputs.remove(0));
                }
                EcBufs {
                    inputs: b.inputs,
                    outputs: b.outputs,
                }
            });
            Err(EcError { error, returned })
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn bufs(n: usize, len: usize) -> Vec<Box<[u8]>> {
        (0..n).map(|_| vec![0u8; len].into_boxed_slice()).collect()
    }

    /// The family this module pins is the header's (`NVSTX_PROVIDER_EC_FAMILY`, mirrored by the shim), and the loader
    /// can receive its completion record.
    #[test]
    fn the_pinned_family_is_the_headers_and_the_loader_takes_its_record() {
        assert_eq!(EC_FAMILY, abi::EC_FAMILY);
        assert!(super::super::cabi::BASIC_RECORD_FAMILIES.contains(&EC_FAMILY));
        let h = include_str!("../../../../schemas/ffi/ext-provider-abi.v1.h");
        assert!(h.contains(&format!("#define NVSTX_PROVIDER_EC_FAMILY \"{EC_FAMILY}\"")));
    }

    /// ALLOW: an encode of k data into m parity, and a reconstruct from exactly k and from k + m members, of one length.
    /// DENY (before anything is lent): k or m of 0, k + m above 64, a present set beyond k + m or under k, counts that
    /// are not the op's, unequal or empty fragments, an unknown op.
    #[test]
    fn a_call_is_shaped_before_anything_is_lent() {
        use abi::{EC_OP_ENCODE as E, EC_OP_QUERY as Q, EC_OP_RECONSTRUCT as R};
        assert_eq!(call_shape(E, 4, 2, 0, &bufs(4, 9), &bufs(2, 9)), Ok(9));
        assert_eq!(
            call_shape(R, 4, 2, 0b11_1100, &bufs(4, 9), &bufs(4, 9)),
            Ok(9)
        );
        assert_eq!(
            call_shape(R, 4, 2, 0b11_1111, &bufs(6, 9), &bufs(4, 9)),
            Ok(9)
        );
        let deny: [(u32, u8, u8, u64, usize, usize, usize); 11] = [
            (E, 0, 2, 0, 0, 2, 9),
            (E, 4, 0, 0, 4, 0, 9),
            (E, 60, 5, 0, 60, 5, 9),
            (E, 4, 2, 1, 4, 2, 9),
            (E, 4, 2, 0, 3, 2, 9),
            (E, 4, 2, 0, 4, 3, 9),
            (E, 4, 2, 0, 4, 2, 0),
            (R, 4, 2, 0b100_0011_1100, 5, 4, 9),
            (R, 4, 2, 0b00_0111, 3, 4, 9),
            (R, 4, 2, 0b11_1100, 4, 3, 9),
            (Q, 4, 2, 0, 4, 2, 9),
        ];
        for (op, k, m, present, i, o, len) in deny {
            assert!(
                call_shape(op, k, m, present, &bufs(i, len), &bufs(o, len)).is_err(),
                "{op} {k}+{m} {present:#b} {i}/{o}x{len}"
            );
        }
        let mut uneven = bufs(4, 9);
        uneven[3] = vec![0u8; 8].into_boxed_slice();
        assert!(call_shape(E, 4, 2, 0, &uneven, &bufs(2, 9)).is_err());
    }
}
