//! The sealed record verifier (SEAM-09 §3.4 "Record verifier", 0.12): the only path by which a stored record read
//! back for a client becomes `TypedBuf<Raw, Verified>`.
//!
//! Sealed since SEAM-09 0.14 by a `&BufferSeal` argument (INV-TR-45): only crates that declare `nv-stx-buffer-seal`
//! can obtain one, and SEAM-01 `[first-party.confined]` allows only this crate and `nv-stx-kernel-buffers`, whose
//! `HostLease::into_verified` passes the lease's own slot memory (CT-WS-66). Every check, including the agreement
//! between the record header and the RecordDirectoryEntry, happens inside this function, so all of it is on the sealed
//! path. Pure: no I/O, no allocation.
//!
//! What it proves, and what it does not (rule (e)): the bytes equal what the store committed for this record, as the
//! committed RecordDirectoryEntry (or, for a sub-record range, the record's own CRC-protected block table, SEAM-05
//! OD-IO-21 (b)) names them. A CRC-32C is an integrity check, not authentication; that the bytes are the ones the client
//! sent is the object payload digest's job (SEAM-05).
//!
//! `Verified` is not constructible outside the crate, and the verifier is the only way in:
//!
//! ```compile_fail,E0599
//! use nv_stx_transport::class::{Raw, TypedBuf, Unverified, Verified};
//! fn forge(b: TypedBuf<Raw, Unverified>) -> TypedBuf<Raw, Verified> {
//!     TypedBuf::<Raw, Verified>::sealed_from(b)
//! }
//! ```
//!
//! The paired positive: the verifier's own signature compiles.
//!
//! ```
//! use nv_stx_transport::class::{Raw, TypedBuf, Unverified, Verified};
//! use nv_stx_transport::verify::{RecordCheck, RecordFacts, VerifyError, seal_record};
//! fn check(
//!     b: TypedBuf<Raw, Unverified>,
//!     mem: &[u8],
//!     header: &RecordFacts,
//!     c: &RecordCheck<'_>,
//! ) -> Result<TypedBuf<Raw, Verified>, (TypedBuf<Raw, Unverified>, VerifyError)> {
//!     seal_record(&nv_stx_buffer_seal::issue(), b, mem, header, c)
//! }
//! ```

use std::sync::OnceLock;

use nv_stx_format::crc32c::{crc32c, crc32c_combine_shifted, crc32c_shift};
use nv_stx_types::repr::{CHUNKING_RAW_FRAMING, COMPRESSION_NONE, ENCRYPTION_NONE};

use crate::class::{Raw, TypedBuf, Unverified, Verified};

/// A record's representation codes (SEAM-02 §3.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordRepr {
    pub encryption: u16,
    pub compression: u16,
    pub chunking: u16,
}

impl RecordRepr {
    /// The all-`none` representation: the stored bytes are the logical bytes.
    pub const NONE: Self = Self {
        encryption: ENCRYPTION_NONE,
        compression: COMPRESSION_NONE,
        chunking: CHUNKING_RAW_FRAMING,
    };
}

/// The facts that name one stored record. The record header (SEAM-04 §3.6, authoritative for the bytes) and the
/// committed RecordDirectoryEntry (SEAM-03) must state the same ones (SEAM-04 §3.17).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordFacts {
    pub record_id: [u8; 16],
    pub security_domain: [u8; 16],
    pub stored_length: u64,
    pub repr: RecordRepr,
}

/// What a read must match. Every value comes from committed metadata the kernel reached through the authenticated
/// manifest (rule (b)), never from the request or from the bytes being checked.
#[derive(Clone, Copy, Debug)]
pub struct RecordCheck<'a> {
    /// The record as the committed RecordDirectoryEntry names it.
    pub directory: RecordFacts,
    /// The directory entry's CRC-32C of the whole stored payload, `[0, stored_length)`.
    pub payload_crc32c: u32,
    /// Which part of the record the buffer holds.
    pub range: CheckRange<'a>,
}

/// Which part of the record the buffer holds.
#[derive(Clone, Copy, Debug)]
pub enum CheckRange<'a> {
    /// The whole stored payload: `stored_length` bytes, checked against `payload_crc32c`.
    Whole,
    /// A block-aligned sub-record window (SEAM-05 OD-IO-21 (b), SEAM-04 §3.8): blocks `first_block ..
    /// first_block + block_crcs.len()` of the record's `check_block_size` blocks, checked against those blocks' CRCs
    /// from the record's block table. The window is exactly `[first_block × check_block_size, min((first_block + n) ×
    /// check_block_size, stored_length))`: when it ends on the record's partial last block, that block's CRC covers
    /// only its stored bytes.
    Blocks {
        check_block_size: u32,
        first_block: u64,
        block_crcs: &'a [u32],
    },
}

/// Why the verifier refused. The buffer comes back `Unverified` and unchanged; the kernel clears its slot (or
/// quarantines it, INV-TR-35) and never hands it out as it stands (rule (d)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// The record header and the RecordDirectoryEntry disagree on the record's identity, domain, length or
    /// representation (rule (c)).
    HeaderMismatch,
    /// Not the all-`none` representation: only it is sealed as `Raw` (rule (c)).
    Representation(RecordRepr),
    /// The buffer's length is not the length of the record part it claims to hold.
    Length { expected: u64, actual: u64 },
    /// The named blocks are not a window of the record: no blocks, a zero block size, a block past the record's end,
    /// or an overflowing bound.
    BlockCoverage,
    /// The slot memory does not hold the buffer's bytes.
    SlotMemory,
    /// A CRC-32C differs: the whole payload (`block` = `None`) or block `block` of the window.
    Crc {
        block: Option<usize>,
        expected: u32,
        actual: u32,
    },
}

/// The most window CRCs one verified buffer carries: a 4 MiB GET slot in 32 KiB windows. A buffer needing more gets
/// none, and its consumer computes its window CRCs itself.
pub const MAX_WINDOW_CRCS: usize = 128;

/// The CRC-32C of each `window`-byte piece of a verified buffer, counted from its start (the last piece may be short),
/// computed in the verifier's own pass over the bytes, so a consumer that frames the buffer in those windows (the
/// storage GET's `WindowPosted`, SEAM-09 §3.6) reads no byte again for its CRCs. Empty until a verification succeeds.
#[derive(Clone, Copy)]
pub struct WindowCrcs {
    window: u32,
    n: usize,
    crcs: [u32; MAX_WINDOW_CRCS],
}

impl WindowCrcs {
    /// No CRCs yet, for windows of `window` bytes.
    pub fn new(window: u32) -> Self {
        Self {
            window,
            n: 0,
            crcs: [0; MAX_WINDOW_CRCS],
        }
    }

    /// The window size the CRCs are for.
    pub fn window(&self) -> u32 {
        self.window
    }

    /// One CRC per window of the verified buffer, in order; empty when the verifier did not fill them.
    pub fn crcs(&self) -> &[u32] {
        self.crcs.get(..self.n).unwrap_or(&[])
    }

    fn push(&mut self, crc: u32) {
        if let Some(c) = self.crcs.get_mut(self.n) {
            *c = crc;
            self.n = self.n.saturating_add(1);
        }
    }
}

impl std::fmt::Debug for WindowCrcs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowCrcs")
            .field("window", &self.window)
            .field("n", &self.n)
            .finish()
    }
}

/// `x^(8·k·4096) mod P` for k = 0..=256: the shift of every 4 KiB-multiple piece up to 1 MiB, computed once, so a
/// piece's combine costs one GF(2) multiply (pieces are cut at check-block and window boundaries, both 4 KiB
/// multiples on every pool and in the storage GET).
fn shift_of(len: usize) -> u32 {
    static SHIFTS: OnceLock<[u32; 257]> = OnceLock::new();
    let table = SHIFTS.get_or_init(|| {
        let mut t = [0u32; 257];
        for (k, s) in (0u64..).zip(t.iter_mut()) {
            *s = crc32c_shift(k.saturating_mul(4096));
        }
        t
    });
    if len.is_multiple_of(4096)
        && let Some(s) = table.get(len / 4096)
    {
        return *s;
    }
    crc32c_shift(u64::try_from(len).unwrap_or(u64::MAX))
}

/// Checks `buf`'s bytes in `slot_mem` against `check` (with the record `header` the read returned) and, only if every
/// check passes, re-types the same buffer `Verified`. The caller (the kernel lease) passes its own slot memory, after
/// the read's completion was observed.
///
/// # Errors
/// [`VerifyError`], with the buffer returned `Unverified` and unchanged.
#[allow(
    clippy::result_large_err,
    reason = "a refusal hands the buffer back by value, so the kernel lease keeps its slot for the clear (rule (d)); \
              boxing it would allocate on the no-allocation data path"
)]
pub fn seal_record(
    _seal: &nv_stx_buffer_seal::BufferSeal,
    buf: TypedBuf<Raw, Unverified>,
    slot_mem: &[u8],
    header: &RecordFacts,
    check: &RecordCheck<'_>,
) -> Result<TypedBuf<Raw, Verified>, (TypedBuf<Raw, Unverified>, VerifyError)> {
    seal_record_windows(_seal, buf, slot_mem, header, check, None)
}

/// [`seal_record`], also filling `windows` (when given) with the CRC-32C of each of its windows of the verified
/// buffer, in the same pass over the bytes. `windows` is filled only when every check passed; a buffer of more than
/// [`MAX_WINDOW_CRCS`] windows (or a zero window) is verified as before and leaves it empty.
///
/// # Errors
/// As [`seal_record`]; `windows` is left empty.
#[allow(
    clippy::result_large_err,
    reason = "a refusal hands the buffer back by value, so the kernel lease keeps its slot for the clear (rule (d)); \
              boxing it would allocate on the no-allocation data path"
)]
pub fn seal_record_windows(
    _seal: &nv_stx_buffer_seal::BufferSeal,
    buf: TypedBuf<Raw, Unverified>,
    slot_mem: &[u8],
    header: &RecordFacts,
    check: &RecordCheck<'_>,
    mut windows: Option<&mut WindowCrcs>,
) -> Result<TypedBuf<Raw, Verified>, (TypedBuf<Raw, Unverified>, VerifyError)> {
    if let Some(w) = windows.as_deref_mut() {
        w.n = 0;
    }
    match verify(&buf, slot_mem, header, check, windows.as_deref_mut()) {
        // SEAM-09 INV-TR-45: Verified only after every check passed over the lease's own bytes
        Ok(()) => Ok(TypedBuf::sealed_from(buf)),
        Err(e) => {
            if let Some(w) = windows {
                w.n = 0;
            }
            Err((buf, e))
        }
    }
}

/// The window size to fill CRCs for, when `windows` asks for some that fit [`MAX_WINDOW_CRCS`] over `len` bytes.
fn wanted(windows: Option<&mut WindowCrcs>, len: usize) -> Option<(usize, &mut WindowCrcs)> {
    let w = windows?;
    let size = usize::try_from(w.window).ok().filter(|s| *s > 0)?;
    (len.div_ceil(size) <= MAX_WINDOW_CRCS).then_some((size, w))
}

fn verify(
    buf: &TypedBuf<Raw, Unverified>,
    slot_mem: &[u8],
    header: &RecordFacts,
    check: &RecordCheck<'_>,
    windows: Option<&mut WindowCrcs>,
) -> Result<(), VerifyError> {
    let dir = check.directory;
    // SEAM-09 INV-TR-45: the header and the committed directory entry name the same record (rule (c))
    if *header != dir {
        return Err(VerifyError::HeaderMismatch);
    }
    // SEAM-09 INV-TR-45: only the all-none representation is sealed as Raw; any other waits for its own verifier
    if dir.repr != RecordRepr::NONE {
        return Err(VerifyError::Representation(dir.repr));
    }
    let len = buf.len();
    match check.range {
        CheckRange::Whole => {
            if len != dir.stored_length {
                return Err(VerifyError::Length {
                    expected: dir.stored_length,
                    actual: len,
                });
            }
            let bytes = buf.view(slot_mem).ok_or(VerifyError::SlotMemory)?;
            // one pass: with windows asked for, each window's CRC is computed and the payload's is their combination
            let actual = match wanted(windows, bytes.len()) {
                None => crc32c(bytes),
                Some((size, w)) => {
                    let mut acc = 0u32;
                    for piece in bytes.chunks(size) {
                        let c = crc32c(piece);
                        w.push(c);
                        acc = crc32c_combine_shifted(acc, c, shift_of(piece.len()));
                    }
                    acc
                }
            };
            if actual != check.payload_crc32c {
                return Err(VerifyError::Crc {
                    block: None,
                    expected: check.payload_crc32c,
                    actual,
                });
            }
            Ok(())
        }
        CheckRange::Blocks {
            check_block_size,
            first_block,
            block_crcs,
        } => {
            let expected = window_len(
                dir.stored_length,
                check_block_size,
                first_block,
                block_crcs.len(),
            )
            .ok_or(VerifyError::BlockCoverage)?;
            if len != expected {
                return Err(VerifyError::Length {
                    expected,
                    actual: len,
                });
            }
            let bytes = buf.view(slot_mem).ok_or(VerifyError::SlotMemory)?;
            let step = usize::try_from(check_block_size).map_err(|_| VerifyError::BlockCoverage)?;
            let Some((size, w)) = wanted(windows, bytes.len()) else {
                for (i, (block, &expected)) in bytes.chunks(step).zip(block_crcs).enumerate() {
                    let actual = crc32c(block);
                    if actual != expected {
                        return Err(VerifyError::Crc {
                            block: Some(i),
                            expected,
                            actual,
                        });
                    }
                }
                return Ok(());
            };
            // one pass: the bytes are cut at every block and every window boundary; each piece's CRC is combined into
            // its block's (checked at the block's end, as above) and its window's (kept at the window's end)
            let (mut at, mut block, mut block_acc, mut win_acc) = (0usize, 0usize, 0u32, 0u32);
            while at < bytes.len() {
                let block_end = block
                    .saturating_add(1)
                    .saturating_mul(step)
                    .min(bytes.len());
                let win_end = (at / size)
                    .saturating_add(1)
                    .saturating_mul(size)
                    .min(bytes.len());
                let end = block_end.min(win_end);
                let piece = bytes.get(at..end).ok_or(VerifyError::BlockCoverage)?;
                let c = crc32c(piece);
                let shift = shift_of(piece.len());
                block_acc = crc32c_combine_shifted(block_acc, c, shift);
                win_acc = crc32c_combine_shifted(win_acc, c, shift);
                if end == block_end {
                    let expected = *block_crcs.get(block).ok_or(VerifyError::BlockCoverage)?;
                    if block_acc != expected {
                        return Err(VerifyError::Crc {
                            block: Some(block),
                            expected,
                            actual: block_acc,
                        });
                    }
                    block = block.saturating_add(1);
                    block_acc = 0;
                }
                if end == win_end {
                    w.push(win_acc);
                    win_acc = 0;
                }
                at = end;
            }
            Ok(())
        }
    }
}

/// The length of blocks `first .. first + n` of a `stored`-byte record: `min((first + n) × bs, stored) − first × bs`,
/// or `None` when that is not a window of the record (no blocks, a zero block size, the last named block starting at
/// or past the record's end, or an overflow).
fn window_len(stored: u64, bs: u32, first: u64, n: usize) -> Option<u64> {
    let bs = u64::from(bs);
    let n = u64::try_from(n).ok().filter(|n| *n > 0 && bs > 0)?;
    let start = first.checked_mul(bs)?;
    let last_start = first.checked_add(n - 1)?.checked_mul(bs)?;
    if last_start >= stored {
        return None;
    }
    let end = first.checked_add(n)?.checked_mul(bs)?.min(stored);
    end.checked_sub(start)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::class::OwnerScope;
    use crate::mint::mint;
    use crate::state::Slot;
    use nv_stx_buffer_seal::issue;
    use nv_stx_types::generation::Generation;
    use nv_stx_types::id::{NamespaceId, RequestId, TenantId};

    fn buf(len: u64) -> TypedBuf<Raw, Unverified> {
        let scope = OwnerScope {
            tenant: TenantId::from_bytes([1; 16]).unwrap(),
            namespace: NamespaceId::from_bytes([2; 16]).unwrap(),
            request: RequestId::from_bytes([3; 16]).unwrap(),
            execution_gen: Generation::FIRST,
            owner_gen: Generation::FIRST,
        };
        mint::<Raw>(&issue(), &mut Slot::new(), 0, 1 << 20, scope, len).unwrap()
    }

    fn record(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 7 + 3) as u8).collect()
    }

    fn facts(stored_length: u64) -> RecordFacts {
        RecordFacts {
            record_id: [7; 16],
            security_domain: [8; 16],
            stored_length,
            repr: RecordRepr::NONE,
        }
    }

    fn whole(mem: &[u8]) -> RecordCheck<'static> {
        RecordCheck {
            directory: facts(mem.len() as u64),
            payload_crc32c: crc32c(mem),
            range: CheckRange::Whole,
        }
    }

    // CT-TR-56: the CRC-32C known answer the oracle rests on (RFC 3720 B.4: 32 bytes of zeros), and an independent
    // implementation (the test-only `crc32c` crate) agrees on a record-sized buffer.
    #[test]
    fn ct_tr_56_crc32c_known_answer() {
        assert_eq!(crc32c(&[0u8; 32]), 0x8A91_36AA);
        let rec = record(70_000);
        assert_eq!(crc32c(&rec), ::crc32c::crc32c(&rec));
    }

    // CT-TR-56 (INV-TR-45): a whole record whose CRC equals the directory's seals Verified, keeping the label; on the
    // same bytes a flipped byte, a wrong expected CRC and a length mismatch are each refused with the buffer unchanged.
    #[test]
    fn ct_tr_56_whole_record_seals_only_on_a_matching_crc() {
        let mem = record(10_000);
        let h = facts(10_000);
        let v = seal_record(&issue(), buf(10_000), &mem, &h, &whole(&mem)).unwrap();
        assert_eq!(v.len(), 10_000);
        assert_eq!(v.view(&mem).unwrap(), &mem[..]);

        let mut flipped = mem.clone();
        flipped[4321] ^= 0x01;
        let (back, e) = seal_record(&issue(), buf(10_000), &flipped, &h, &whole(&mem))
            .err()
            .unwrap();
        assert!(matches!(e, VerifyError::Crc { block: None, .. }), "{e:?}");
        assert_eq!(back.len(), 10_000);

        let wrong = RecordCheck {
            payload_crc32c: crc32c(&mem) ^ 1,
            ..whole(&mem)
        };
        assert!(matches!(
            seal_record(&issue(), buf(10_000), &mem, &h, &wrong)
                .err()
                .unwrap()
                .1,
            VerifyError::Crc { .. }
        ));

        let (_, e) = seal_record(&issue(), buf(9_999), &mem, &h, &whole(&mem))
            .err()
            .unwrap();
        assert_eq!(
            e,
            VerifyError::Length {
                expected: 10_000,
                actual: 9_999
            }
        );
        // slot memory shorter than the buffer is refused, never read short
        let (_, e) = seal_record(&issue(), buf(10_000), &mem[..9_999], &h, &whole(&mem))
            .err()
            .unwrap();
        assert_eq!(e, VerifyError::SlotMemory);
    }

    // CT-TR-56 (rule (c)): the header must state what the directory states: another record ID, security domain,
    // length or representation in the header is refused even when the bytes and CRC match.
    #[test]
    fn ct_tr_56_header_and_directory_must_agree() {
        let mem = record(4096);
        let base = facts(4096);
        for header in [
            RecordFacts {
                record_id: [9; 16],
                ..base
            },
            RecordFacts {
                security_domain: [9; 16],
                ..base
            },
            RecordFacts {
                stored_length: 4095,
                ..base
            },
            RecordFacts {
                repr: RecordRepr {
                    compression: nv_stx_types::repr::COMPRESSION_LZ4,
                    ..RecordRepr::NONE
                },
                ..base
            },
        ] {
            let (_, e) = seal_record(&issue(), buf(4096), &mem, &header, &whole(&mem))
                .err()
                .unwrap();
            assert_eq!(e, VerifyError::HeaderMismatch);
        }
        // the paired positive: an agreeing header seals
        assert!(seal_record(&issue(), buf(4096), &mem, &base, &whole(&mem)).is_ok());
    }

    // CT-TR-56 (rule (c)): any representation other than all-none is refused even when header, directory and CRC
    // agree.
    #[test]
    fn ct_tr_56_only_the_all_none_representation_seals() {
        let mem = record(4096);
        for repr in [
            RecordRepr {
                encryption: nv_stx_types::repr::ENCRYPTION_AES_256_GCM,
                ..RecordRepr::NONE
            },
            RecordRepr {
                compression: nv_stx_types::repr::COMPRESSION_LZ4,
                ..RecordRepr::NONE
            },
            RecordRepr {
                chunking: nv_stx_types::repr::CHUNKING_FIXED_SIZE,
                ..RecordRepr::NONE
            },
        ] {
            let f = RecordFacts {
                repr,
                ..facts(4096)
            };
            let check = RecordCheck {
                directory: f,
                ..whole(&mem)
            };
            let (_, e) = seal_record(&issue(), buf(4096), &mem, &f, &check)
                .err()
                .unwrap();
            assert_eq!(e, VerifyError::Representation(repr));
        }
        // the paired positive: the same bytes and CRC with all-none seal
        assert!(seal_record(&issue(), buf(4096), &mem, &facts(4096), &whole(&mem)).is_ok());
    }

    const BS: usize = 4096;

    fn blocks(stored: usize, first_block: u64, crcs: &[u32]) -> RecordCheck<'_> {
        RecordCheck {
            directory: facts(stored as u64),
            payload_crc32c: 0, // not used for a window
            range: CheckRange::Blocks {
                check_block_size: BS as u32,
                first_block,
                block_crcs: crcs,
            },
        }
    }

    // CT-TR-56 (OD-IO-21 (b)): a block-aligned window seals when its covering blocks match; a flipped byte in a
    // covering block refuses it and names the block; a flip outside the window does not matter.
    #[test]
    fn ct_tr_56_blocks_seal_only_the_covering_blocks() {
        let stored = 4 * BS + 100; // four full blocks and a 100-byte partial last block
        let rec = record(stored);
        let table: Vec<u32> = rec.chunks(BS).map(crc32c).collect();
        let h = facts(stored as u64);
        // window = blocks 1..=2 of the record, placed at the start of the slot
        let window = rec[BS..3 * BS].to_vec();
        let check = blocks(stored, 1, &table[1..3]);
        assert!(seal_record(&issue(), buf(2 * BS as u64), &window, &h, &check).is_ok());
        // a flip in block 0 or in the last block is outside the window: the window still seals
        let mut rec2 = rec.clone();
        rec2[10] ^= 1;
        rec2[4 * BS + 5] ^= 1;
        assert!(seal_record(&issue(), buf(2 * BS as u64), &rec2[BS..3 * BS], &h, &check).is_ok());
        // a flip in the second covering block is refused as block 1 of the window
        let mut w = window.clone();
        w[BS + 7] ^= 0x80;
        let (_, e) = seal_record(&issue(), buf(2 * BS as u64), &w, &h, &check)
            .err()
            .unwrap();
        assert!(
            matches!(e, VerifyError::Crc { block: Some(1), .. }),
            "{e:?}"
        );
    }

    // CT-TR-56: a window ending on the record's partial last block is exactly min((first + n) × bs, stored) − first ×
    // bs bytes, and that block's CRC covers only its stored bytes. A buffer padded to the full block is refused.
    #[test]
    fn ct_tr_56_a_window_ending_on_the_partial_last_block() {
        let stored = 4 * BS + 100;
        let rec = record(stored);
        let table: Vec<u32> = rec.chunks(BS).map(crc32c).collect();
        let h = facts(stored as u64);
        let check = blocks(stored, 3, &table[3..5]);
        // blocks 3 and 4: one full block and the 100-byte tail
        assert!(seal_record(&issue(), buf((BS + 100) as u64), &rec[3 * BS..], &h, &check).is_ok());
        // the tail alone
        let tail = blocks(stored, 4, &table[4..5]);
        assert!(seal_record(&issue(), buf(100), &rec[4 * BS..], &h, &tail).is_ok());
        // padded to a full block: refused, never sealed over bytes past the record's end
        let mut padded = rec[3 * BS..].to_vec();
        padded.resize(2 * BS, 0);
        let (_, e) = seal_record(&issue(), buf(2 * BS as u64), &padded, &h, &check)
            .err()
            .unwrap();
        assert_eq!(
            e,
            VerifyError::Length {
                expected: (BS + 100) as u64,
                actual: 2 * BS as u64
            }
        );
    }

    // CT-TR-56: the named blocks must be a window of the record: no blocks, a zero block size, a block past the
    // record's end and an overflowing block number are refused; a buffer one byte off the window is refused.
    #[test]
    fn ct_tr_56_blocks_refuse_a_wrong_coverage() {
        let stored = 3 * BS;
        let rec = record(stored);
        let table: Vec<u32> = rec.chunks(BS).map(crc32c).collect();
        let h = facts(stored as u64);
        let mut zero_bs = blocks(stored, 0, &table);
        zero_bs.range = CheckRange::Blocks {
            check_block_size: 0,
            first_block: 0,
            block_crcs: &table,
        };
        let bad = [
            blocks(stored, 0, &table[..0]),        // no blocks
            zero_bs,                               // block size 0
            blocks(stored, 2, &table[..2]),        // blocks 2..=3, but the record has only 0..=2
            blocks(stored, u64::MAX, &table[..1]), // overflowing block number
        ];
        for c in bad {
            let (_, e) = seal_record(&issue(), buf(BS as u64), &rec, &h, &c)
                .err()
                .unwrap();
            assert_eq!(e, VerifyError::BlockCoverage, "{c:?}");
        }
        for len in [3 * BS - 1, 3 * BS + 1] {
            let (_, e) = seal_record(
                &issue(),
                buf(len as u64),
                &rec,
                &h,
                &blocks(stored, 0, &table),
            )
            .err()
            .unwrap();
            assert!(matches!(e, VerifyError::Length { .. }), "{e:?}");
        }
        // the paired positive: exactly the three blocks seal
        assert!(
            seal_record(
                &issue(),
                buf(stored as u64),
                &rec,
                &h,
                &blocks(stored, 0, &table)
            )
            .is_ok()
        );
    }

    // The fused window CRCs (storage GET WindowPosted, 61,440-byte windows over 65,536-byte check blocks, so the two
    // boundaries never line up): every window's CRC equals a separate pass over that window, for a whole record and a
    // block window with a partial last block; a refused buffer leaves none; too many windows verify as before with none.
    #[test]
    fn sealed_window_crcs_equal_a_separate_pass_and_only_on_success() {
        const W: usize = 61_440;
        const CBS: usize = 65_536;
        let stored = 9 * CBS + 1_234;
        let rec = record(stored);
        let h = facts(stored as u64);
        let per_window = |b: &[u8]| b.chunks(W).map(crc32c).collect::<Vec<u32>>();

        // whole record
        let mut w = WindowCrcs::new(W as u32);
        let v = seal_record_windows(
            &issue(),
            buf(stored as u64),
            &rec,
            &h,
            &whole(&rec),
            Some(&mut w),
        );
        assert!(v.is_ok());
        assert_eq!(w.crcs(), &per_window(&rec)[..]);
        assert_eq!(w.crcs().len(), stored.div_ceil(W));

        // blocks 2.. of the record (its window holds the partial last block)
        let table: Vec<u32> = rec.chunks(CBS).map(crc32c).collect();
        let win = &rec[2 * CBS..];
        let check = RecordCheck {
            directory: h,
            payload_crc32c: 0,
            range: CheckRange::Blocks {
                check_block_size: CBS as u32,
                first_block: 2,
                block_crcs: &table[2..],
            },
        };
        let mut w = WindowCrcs::new(W as u32);
        assert!(
            seal_record_windows(
                &issue(),
                buf(win.len() as u64),
                win,
                &h,
                &check,
                Some(&mut w)
            )
            .is_ok()
        );
        assert_eq!(w.crcs(), &per_window(win)[..]);

        // DENY: a flipped byte refuses the buffer, names its block, and leaves no window CRCs
        let mut bad = win.to_vec();
        bad[3 * CBS + 17] ^= 0x40;
        let mut w = WindowCrcs::new(W as u32);
        let (_, e) = seal_record_windows(
            &issue(),
            buf(win.len() as u64),
            &bad,
            &h,
            &check,
            Some(&mut w),
        )
        .err()
        .unwrap();
        assert!(
            matches!(e, VerifyError::Crc { block: Some(3), .. }),
            "{e:?}"
        );
        assert!(w.crcs().is_empty());
        let mut flipped = rec.clone();
        flipped[W + 5] ^= 1;
        let mut w = WindowCrcs::new(W as u32);
        assert!(
            seal_record_windows(
                &issue(),
                buf(stored as u64),
                &flipped,
                &h,
                &whole(&rec),
                Some(&mut w)
            )
            .is_err()
        );
        assert!(w.crcs().is_empty());

        // more windows than MAX_WINDOW_CRCS: verified as before, no CRCs
        let mut w = WindowCrcs::new(4096);
        assert!(
            seal_record_windows(
                &issue(),
                buf(stored as u64),
                &rec,
                &h,
                &whole(&rec),
                Some(&mut w)
            )
            .is_ok()
        );
        assert!(w.crcs().is_empty());
    }
}
