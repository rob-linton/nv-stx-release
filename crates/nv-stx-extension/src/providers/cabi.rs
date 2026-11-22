//! The provisional `CAbiModule` loader (SEAM-16 0.19 §3.19.4; WP-M0-15 F46, the CT-EXT-46 prototype). Allowlisted
//! unsafe module: every `unsafe` block carries a `// SAFETY:` comment with the ownership, bounds, aliasing and
//! lifetime clauses (SEAM-01 INV-WS-04).
//!
//! Loading follows §3.19.4 and mirrors the NVIDIA shim's loader (SEAM-10 §3.2):
//! 1. hash the library's bytes on the opened file descriptor, and refuse a mismatch with the admitted digest before
//!    anything is loaded (INV-EXT-42);
//! 2. `dlopen("/proc/self/fd/<n>", RTLD_NOW | RTLD_LOCAL)` through a duplicate descriptor that is never closed, so
//!    the name belongs to this library alone (dlopen reuses an already-loaded object by name, and descriptor numbers
//!    are reused after a close);
//! 3. resolve only `nvstx_provider_query_v1`, and check that the mapping holding it is backed by the hashed file (same
//!    device and inode in `/proc/self/maps`), so the code about to run is the bytes verified, whatever dlopen matched;
//! 4. validate the table (header, required flags, family, reserved fields, every function present);
//! 5. never `dlclose` while the process lives.
//!
//! Precondition, as for the shim: the release store is read-only to the service account (SEAM-19), so no writer can
//! change the inode between the hash and the load. The loader is not a defence against a writer of the store.
//!
//! Batches run synchronously. The data path lends its own buffers ([`CAbiModule::run_batch_lent`], SEAM-16 0.20
//! §3.19.4, D36): the caller moves a [`LentBatch`] in, the provider reads and writes those buffers in place, and the
//! batch comes back with the completion, with no copy and no allocation once the descriptor arrays have grown. If the
//! provider fail-stops or never completes, the lent buffers are leaked rather than freed, so a provider that still
//! holds a pointer can never write into freed memory (§3.19.4: outstanding buffers stay pinned until completion or
//! qualified fencing). [`CAbiModule::run_batch`] wraps that path by copying, only for callers that cannot move their
//! buffers in (borrowed or non-owned buffers, off the data path) and for the measurement prototype; the data path
//! (compression, encryption, EC) never calls it, which CT-EXT-97 checks over the workspace's product sources.

use std::collections::BTreeMap;
use std::ffi::{CStr, CString, c_void};
use std::fmt;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use nv_stx_provider_abi::abi::{
    self, BasicCompletion, NVSTX_E_PANIC, NVSTX_OK, ProviderApiV1, ProviderBuf, ProviderCtx,
    QueryFn, Status,
};

/// The largest provider library this loader hashes and loads.
pub const MAX_LIBRARY_BYTES: u64 = 64 * 1024 * 1024;

/// How long after a cancel the loader keeps waiting for the owed completion before it fail-stops the module.
pub const CANCEL_GRACE: Duration = Duration::from_millis(500);

/// The families whose completion record is the 16-byte [`BasicCompletion`], the only record this loader's `poll`
/// buffer holds. The record is family-defined (§3.19.4 0.19), so a family outside this list could write a larger record
/// past the host's array; such a library is refused before `init`. The test families of this prototype (the
/// CT-EXT-93/94 fixture, and the CT-EXT-46 measurement providers that S0.15 PR-3 adds in `tests/scenarios`), and the one
/// product family, `nv-stx.ec.v1` (S4.12; the XO's ruling of 12 November 2026 under OD-EXT-03 interim (b)). This list
/// says only which record shape the loader can receive; which family a product artifact may load is pinned by its
/// caller ([`super::ec`]) and by check-layers (CT-EXT-95).
pub const BASIC_RECORD_FAMILIES: &[&str] = &[
    "nv-stx.test.xor.v1",
    "nv-stx.test.null.v1",
    "nv-stx.test.aes-gcm.v1",
    "nv-stx.test.lz4.v1",
    abi::EC_FAMILY,
];

/// Why a module could not be loaded or used. Every variant is fail-closed: nothing falls back to another provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CAbiError {
    /// The file could not be read or is larger than [`MAX_LIBRARY_BYTES`].
    Read(String),
    /// The bytes on the descriptor do not hash to the admitted digest; nothing was loaded.
    DigestMismatch,
    /// `dlopen` failed (the `dlerror` text).
    Dlopen(String),
    /// The library does not export `nvstx_provider_query_v1`.
    MissingSymbol,
    /// The query returned a non-zero status.
    QueryRefused(Status),
    /// The table broke a §3.19.4 rule.
    BadTable(String),
    /// The library's family is not the admitted one, or its completion record is not one this loader can receive
    /// ([`BASIC_RECORD_FAMILIES`]). Refused before `init`, so the provider never ran.
    Family(String),
    /// `init` returned a non-zero status.
    InitRefused(Status),
    /// The provider refused the batch or completed it with a non-zero status. The completion was received, so no
    /// buffer is outstanding.
    Provider(Status),
    /// The provider panicked or never completed: the module is fail-stopped and its lent buffers stay leaked.
    FailStopped,
    /// The family's fail-stops in this process have leaked [`LEAK_CAP_BATCHES`] batches or [`LEAK_CAP_BYTES`] bytes,
    /// so the loader refuses the family until the process restarts (§3.19.4): [`CAbiModule::load`] loads nothing,
    /// and [`CAbiModule::run_batch_lent`] on a module of the family returns its batch unsubmitted.
    LeakCap {
        /// Lent batches the family's fail-stops have leaked.
        batches: u64,
        /// Bytes those batches hold.
        bytes: u64,
    },
}

/// A family whose fail-stops have leaked this many lent batches in this process is refused by [`CAbiModule::load`]
/// until the process restarts. A leaked batch is the safe end of a fail-stop (the provider may still hold it), so a
/// provider that keeps failing must not be allowed to keep leaking.
pub const LEAK_CAP_BATCHES: u64 = 4;

/// The same cap in bytes: the lent buffers and descriptor arrays the family's fail-stops have leaked.
pub const LEAK_CAP_BYTES: u64 = 64 * 1024 * 1024;

/// Per family: (batches, bytes) leaked by fail-stops in this process.
static LEAKS: Mutex<BTreeMap<String, (u64, u64)>> = Mutex::new(BTreeMap::new());

/// Set once any family reaches the cap, so a batch's check is one load until then (the data path's fast path).
static ANY_CAPPED: AtomicBool = AtomicBool::new(false);

/// Whether `family` has reached the leak cap.
fn capped(family: &str) -> Option<(u64, u64)> {
    if !ANY_CAPPED.load(Ordering::Acquire) {
        return None;
    }
    let (batches, bytes) = leaked(family);
    (batches >= LEAK_CAP_BATCHES || bytes >= LEAK_CAP_BYTES).then_some((batches, bytes))
}

/// The SEAM-18 `err` fields of the leak event: `(code, kind, retry, effect)` as SEAM-20 names. The code is the one every
/// [`CAbiError`] reports, and its kind comes from the registry. The retry class is chosen here, at the raise site, from
/// the code's allowed classes: `backoff` while the family is below the cap, `after_change` once this fail-stop capped
/// it (only a process restart clears the cap). The effect is `none`: no part of the batch is returned or committed,
/// and whatever the provider wrote stays in leaked memory no reader sees. A registry without the code, or a class it
/// does not allow, gives `unregistered` fields rather than a panic on the fail-stop path.
fn leak_err_fields(capped: bool) -> (&'static str, &'static str, &'static str, &'static str) {
    use nv_stx_errors::{Effect, RetryClass};
    let retry = if capped {
        RetryClass::AfterChange
    } else {
        RetryClass::Backoff
    };
    match nv_stx_errors::registry::lookup(nv_stx_errors::ext::EXT_PROVIDER_UNAVAILABLE) {
        Some(e) if e.allows_retry(retry) && e.allows_effect(Effect::None) => (
            e.name(),
            e.kind().public_code(),
            retry.name(),
            Effect::None.name(),
        ),
        _ => (
            CAbiError::FailStopped.code_name(),
            "unregistered",
            "unregistered",
            "unregistered",
        ),
    }
}

fn leaks() -> MutexGuard<'static, BTreeMap<String, (u64, u64)>> {
    // the tally is plain counters, consistent after any panic, so a poisoned lock is still safe to read and update
    LEAKS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The lent batches and bytes that `family`'s fail-stops have leaked in this process (for metrics and operators).
pub fn leaked(family: &str) -> (u64, u64) {
    leaks().get(family).copied().unwrap_or((0, 0))
}

impl fmt::Display for CAbiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for CAbiError {}

impl CAbiError {
    /// The registered SEAM-20 code name a caller reports. A module that cannot be loaded or has failed makes the
    /// dependent operations unavailable (§3.19.4; MVP §20 L1448).
    pub fn code_name(&self) -> &'static str {
        "EXT_PROVIDER_UNAVAILABLE"
    }
}

/// The checks of §3.19.4 on a table the provider's query filled: header, required flags, family, reserved fields and
/// every function present. Returns the family name.
pub fn validate_table(t: &ProviderApiV1) -> Result<String, CAbiError> {
    let bad = |why: &str| Err(CAbiError::BadTable(why.to_owned()));
    if t.hdr.struct_size != abi::TABLE_SIZE {
        return bad("hdr.struct_size is not the v1 table size");
    }
    if t.hdr.struct_version != abi::TABLE_STRUCT_VERSION {
        return bad("hdr.struct_version is not 1");
    }
    if t.hdr.required_flags & !abi::KNOWN_REQUIRED_FLAGS != 0 {
        return bad("an unknown required flag is set");
    }
    if t.reserved0 != 0 || t.reserved1.iter().any(|b| *b != 0) {
        return bad("a reserved field is not zero");
    }
    let Ok(family) = CStr::from_bytes_until_nul(&t.family) else {
        return bad("family has no NUL within 64 bytes");
    };
    let Ok(family) = family.to_str() else {
        return bad("family is not UTF-8");
    };
    if family.is_empty() {
        return bad("family is empty");
    }
    if t.describe.is_none()
        || t.init.is_none()
        || t.submit_batch.is_none()
        || t.poll.is_none()
        || t.cancel.is_none()
        || t.fini.is_none()
    {
        return bad("a table function is missing");
    }
    Ok(family.to_owned())
}

/// A loaded, validated and initialised provider library.
pub struct CAbiModule {
    table: ProviderApiV1,
    ctx: ProviderCtx,
    family: String,
    family_version: (u16, u16),
    fail_stopped: AtomicBool,
    next_op: AtomicU64,
    /// The descriptor arrays lent with each batch, reused so a steady batch size allocates nothing (§3.19.4 0.20).
    in_desc: Vec<ProviderBuf>,
    out_desc: Vec<ProviderBuf>,
}

/// Buffers a data-path caller owns and lends to the provider for one batch with
/// [`CAbiModule::run_batch_lent`] (SEAM-16 0.20 §3.19.4). Each buffer is its own allocation, so no output overlaps an
/// input or another output by construction. Its `Debug` shows buffer counts and byte totals, never a payload byte.
#[derive(Default)]
pub struct LentBatch {
    /// The batch's input buffers, read by the provider.
    pub inputs: Vec<Box<[u8]>>,
    /// The batch's output buffers, written by the provider.
    pub outputs: Vec<Box<[u8]>>,
}

// SEAM-18 INV-TEL-07: payload bytes have no log form; a batch (or a `LentError` carrying one) formats as counts and
// lengths, so an error formatted with `{:?}` stays a few dozen bytes whatever the batch holds
impl fmt::Debug for LentBatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let total = |bufs: &[Box<[u8]>]| bufs.iter().map(|b| b.len() as u64).sum::<u64>();
        write!(
            f,
            "LentBatch {{ inputs: {} buffers / {} bytes, outputs: {} buffers / {} bytes }}",
            self.inputs.len(),
            total(&self.inputs),
            self.outputs.len(),
            total(&self.outputs)
        )
    }
}

/// Why a lent batch did not complete, and whether its buffers came back. `returned` is `None` only after a fail-stop
/// during the batch, when the buffers are leaked because the provider may still hold them.
#[derive(Debug)]
pub struct LentError {
    /// The failure.
    pub error: CAbiError,
    /// The batch, when the provider holds nothing of it.
    pub returned: Option<LentBatch>,
}

impl fmt::Debug for CAbiModule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CAbiModule")
            .field("family", &self.family)
            .field("fail_stopped", &self.is_fail_stopped())
            .finish_non_exhaustive()
    }
}

impl CAbiModule {
    /// Loads the provider library open on `file`, whose bytes must hash to `admitted` and whose table must declare
    /// the admitted `family`, and initialises one instance with `cfg`.
    pub fn load(
        file: &File,
        admitted: &[u8; 32],
        family: &str,
        cfg: &[u8],
    ) -> Result<CAbiModule, CAbiError> {
        // SEAM-16 INV-EXT-30: a fail-stop leaks the lent batch rather than free memory the provider may still hold, so
        // a family that keeps fail-stopping is refused here, before anything is read or loaded, once its leaks reach
        // the cap
        let (batches, bytes) = leaked(family);
        if batches >= LEAK_CAP_BATCHES || bytes >= LEAK_CAP_BYTES {
            return Err(CAbiError::LeakCap { batches, bytes });
        }
        // A duplicate descriptor, kept open for the life of the process once the library is loaded. dlopen first
        // matches an already-loaded object by its name, and `/proc/self/fd/<n>` names a descriptor number, which the
        // kernel reuses after a close. With a number that is never closed, the name belongs to this library alone, and
        // dlopen can never hand back another library's handle (found by CT-EXT-93/94 running in parallel: a later
        // load received an earlier fixture's handle, so the new bytes were hashed but the old code ran).
        let keep = file
            .try_clone()
            .map_err(|e| CAbiError::Read(e.to_string()))?;
        let file = &keep;
        let len = file
            .metadata()
            .map_err(|e| CAbiError::Read(e.to_string()))?
            .len();
        if len > MAX_LIBRARY_BYTES {
            return Err(CAbiError::Read(format!("{len} bytes is over the limit")));
        }
        let mut bytes =
            vec![0u8; usize::try_from(len).map_err(|e| CAbiError::Read(e.to_string()))?];
        file.read_exact_at(&mut bytes, 0)
            .map_err(|e| CAbiError::Read(e.to_string()))?;
        // SEAM-16 INV-EXT-42: the library is the admitted release's bytes, checked before anything is loaded
        if nv_stx_package::sha256(&bytes) != *admitted {
            return Err(CAbiError::DigestMismatch);
        }
        let path = CString::new(format!("/proc/self/fd/{}", file.as_raw_fd()))
            .map_err(|e| CAbiError::Dlopen(e.to_string()))?;
        // SAFETY: ownership: dlopen returns a handle this module keeps for the life of the process and never closes.
        // bounds: dlopen reads `path` up to its NUL. aliasing: `path` is a local that nothing else uses. lifetime:
        // `path` outlives the call, and the library stays mapped because the handle is never closed.
        let lib = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if lib.is_null() {
            return Err(CAbiError::Dlopen(dlerror_text()));
        }
        // the library is now loaded under this descriptor's name for good: keep the descriptor open for good too, on
        // every path from here, including the refusals below
        let file: &'static File = Box::leak(Box::new(keep));
        // SAFETY: ownership: `lib` is the live handle from dlopen above, never closed. bounds: dlsym reads the symbol
        // name up to its NUL (a static C string). aliasing: nothing else uses `lib` here. lifetime: the symbol stays
        // valid because the library is never unloaded.
        let sym = unsafe { libc::dlsym(lib, abi::QUERY_SYMBOL.as_ptr()) };
        if sym.is_null() {
            return Err(CAbiError::MissingSymbol);
        }
        // SEAM-16 INV-EXT-42: the code about to run is mapped from the file just hashed (same device and inode),
        // whatever dlopen matched by name; another object behind a reused name is refused, never called
        match mapped_from(sym as usize, file) {
            Ok(true) => {}
            Ok(false) => {
                return Err(CAbiError::Dlopen(
                    "the loaded object is not the file that was verified".into(),
                ));
            }
            Err(e) => return Err(CAbiError::Read(e)),
        }
        // SAFETY: ownership: the symbol is code in the library, which stays loaded. bounds: §3.19.4 fixes the
        // symbol's signature as `QueryFn`, and the cast changes only the pointer's Rust type. aliasing: a function
        // pointer is not data. lifetime: valid for the life of the process (no dlclose).
        let query = unsafe { std::mem::transmute::<*mut c_void, QueryFn>(sym) };
        let mut table = ProviderApiV1::zeroed();
        // SAFETY: ownership: `table` is a local the provider writes once. bounds: `out_size` is the table's exact
        // size. aliasing: no other reference to `table` exists during the call. lifetime: `table` outlives the call.
        let status = unsafe {
            query(
                abi::ABI_MAJOR,
                abi::ABI_MINOR,
                &mut table,
                u64::from(abi::TABLE_SIZE),
            )
        };
        if status != NVSTX_OK {
            return Err(CAbiError::QueryRefused(status));
        }
        let declared = validate_table(&table)?;
        // SEAM-16 INV-EXT-42: activation binds the admitted family's ABI. The completion record is family-defined, and
        // `poll` hands the provider an array of 16-byte BasicCompletion records, so only a family known to use that
        // record may run; checked before init, so a refused provider's init, submit_batch and poll never run (its ELF
        // constructors and query already have, as for any admitted library)
        if declared != family {
            return Err(CAbiError::Family(format!(
                "the library declares `{declared}`, the admission names `{family}`"
            )));
        }
        if !BASIC_RECORD_FAMILIES.contains(&family) {
            return Err(CAbiError::Family(format!(
                "`{family}` has no completion record this loader can receive"
            )));
        }
        let family = declared;
        let mut ctx = ProviderCtx::default();
        let init = table.init.ok_or(CAbiError::BadTable("init".into()))?;
        // SAFETY: ownership: `cfg` is the caller's, lent for this call; `ctx` is a local the provider writes. bounds:
        // `cfg.len()` bytes at `cfg.as_ptr()`. aliasing: the provider only reads `cfg`; nothing else references `ctx`.
        // lifetime: both outlive the call, and the provider copies what it keeps.
        let status = unsafe { init(cfg.as_ptr().cast::<c_void>(), cfg.len() as u64, &mut ctx) };
        if status != NVSTX_OK {
            return Err(CAbiError::InitRefused(status));
        }
        Ok(CAbiModule {
            family_version: (table.family_major, table.family_minor),
            table,
            ctx,
            family,
            fail_stopped: AtomicBool::new(false),
            next_op: AtomicU64::new(1),
            in_desc: Vec::new(),
            out_desc: Vec::new(),
        })
    }

    /// The contract family the provider declared.
    pub fn family(&self) -> &str {
        &self.family
    }

    /// The family's major and minor version.
    pub fn family_version(&self) -> (u16, u16) {
        self.family_version
    }

    /// Whether the module is fail-stopped: every later call is refused.
    pub fn is_fail_stopped(&self) -> bool {
        self.fail_stopped.load(Ordering::Acquire)
    }

    /// The provider's `describe` text (at most [`MAX_DESCRIBE_BYTES`], printable UTF-8), or `None` when the module is fail-stopped or the text
    /// cannot be read. Information only: no caller decides anything from it. A panic in `describe` fail-stops the
    /// module (the provider's own latch already refuses every later call), so later batches are refused before
    /// anything is lent.
    pub fn describe(&self) -> Option<String> {
        if self.is_fail_stopped() {
            return None;
        }
        let f = self.table.describe?;
        match read_describe(f) {
            Ok(text) => Some(text),
            Err(NVSTX_E_PANIC) => {
                self.fail_stopped.store(true, Ordering::Release);
                None
            }
            Err(_) => None,
        }
    }

    /// Runs one batch to its completion over borrowed slices, by copying: `inputs` are copied into owned buffers, the
    /// batch runs through [`CAbiModule::run_batch_lent`], and the outputs are copied back only after a successful
    /// completion. **Never the data path** (§3.19.4; the XO's ruling of 4 November 2026): the module-owned staging
    /// copy exists only for a caller that cannot move its buffers in (borrowed or non-owned buffers, off the data path)
    /// and for the measurement prototype. A borrowed slice's lifetime ends when this call returns, so it can never be
    /// lent to a provider that may keep a pointer past a fail-stop. The data path (compression, encryption, EC) owns its
    /// buffers and lends them with `run_batch_lent`; CT-EXT-97 refuses any product caller of this method that its
    /// allowlist does not name.
    /// Returns the provider's `out_len`, never above the outputs' total length (a larger one is refused as
    /// `Provider(NVSTX_E_INTERNAL)` and the outputs are left untouched).
    pub fn run_batch(
        &mut self,
        inputs: &[&[u8]],
        outputs: &mut [&mut [u8]],
        timeout: Duration,
    ) -> Result<u32, CAbiError> {
        let batch = LentBatch {
            inputs: inputs.iter().map(|s| Box::<[u8]>::from(*s)).collect(),
            outputs: outputs
                .iter()
                .map(|s| vec![0u8; s.len()].into_boxed_slice())
                .collect(),
        };
        match self.run_batch_lent(batch, timeout) {
            Ok((back, out_len)) => {
                for (dst, src) in outputs.iter_mut().zip(&back.outputs) {
                    dst.copy_from_slice(src);
                }
                Ok(out_len)
            }
            Err(e) => Err(e.error),
        }
    }

    /// Runs one batch to its completion by lending the caller's buffers to the provider, with no copy and, once the
    /// module's descriptor arrays have grown to the batch size, no allocation (SEAM-16 0.20 §3.19.4; the D36 data
    /// path). The batch moves in and comes back with the completion's `out_len`, which is never above the outputs'
    /// total length (a larger one is refused as `Provider(NVSTX_E_INTERNAL)`, the batch returned).
    ///
    /// The batch is returned on every path where the provider holds nothing: a refusal before acceptance, a completion
    /// with an error status, an `out_len` above the outputs, an overflowing deadline, or a module already fail-stopped.
    /// On a fail-stop during the batch (a panic, a completion that never comes within `timeout` plus [`CANCEL_GRACE`],
    /// or a `poll` count above the host's array) the batch is leaked, never freed and never returned (`returned:
    /// None`), because the provider may still hold its pointers (§3.19.4 lifetime rules; INV-EXT-30).
    pub fn run_batch_lent(
        &mut self,
        mut batch: LentBatch,
        timeout: Duration,
    ) -> Result<(LentBatch, u32), LentError> {
        let back = |error: CAbiError, batch: LentBatch| {
            Err(LentError {
                error,
                returned: Some(batch),
            })
        };
        if self.is_fail_stopped() {
            return back(CAbiError::FailStopped, batch);
        }
        // a family that reached the leak cap is disabled for its loaded modules too, not only for new loads
        if let Some((batches, bytes)) = capped(&self.family) {
            return back(CAbiError::LeakCap { batches, bytes }, batch);
        }
        let (Some(submit), Some(poll), Some(cancel)) =
            (self.table.submit_batch, self.table.poll, self.table.cancel)
        else {
            return back(
                CAbiError::BadTable("a table function is missing".into()),
                batch,
            );
        };
        let (Ok(n_in), Ok(n_out)) = (
            u32::try_from(batch.inputs.len()),
            u32::try_from(batch.outputs.len()),
        ) else {
            return back(CAbiError::Provider(abi::NVSTX_E_LIMIT_EXCEEDED), batch);
        };
        // a timeout so large the deadline overflows is refused before anything is submitted (no completion owed)
        let Some(deadline) = Instant::now().checked_add(timeout) else {
            return back(CAbiError::Provider(abi::NVSTX_E_INVALID_ARGUMENT), batch);
        };
        // the module's descriptor arrays are reused across batches: once grown, filling them allocates nothing
        self.in_desc.clear();
        self.in_desc
            .extend(batch.inputs.iter().map(|b| desc(b.as_ptr(), b.len())));
        self.out_desc.clear();
        self.out_desc.extend(
            batch
                .outputs
                .iter_mut()
                .map(|b| desc(b.as_mut_ptr().cast_const(), b.len())),
        );
        let op_id = self.next_op.fetch_add(1, Ordering::Relaxed);
        // SAFETY: ownership: the batch's buffers are the caller's, moved into this call and lent to the provider until
        // the operation's completion; the descriptor arrays are the module's; on a fail-stop both are leaked, never
        // freed. bounds: each descriptor names exactly its buffer's length (a zero-length buffer's dangling pointer is
        // never dereferenced: the shim treats length 0 as an empty slice), and n_in/n_out are the arrays' lengths.
        // aliasing: every buffer is its own Box, so no output overlaps an input or another output, and Rust touches
        // none of them until the completion. lifetime: they live until the completion below, or forever on fail-stop.
        let status = unsafe {
            submit(
                self.ctx,
                self.in_desc.as_ptr(),
                n_in,
                self.out_desc.as_ptr(),
                n_out,
                op_id,
            )
        };
        // SEAM-16 INV-EXT-30: a panic, a broken poll or a completion missing after cancel and grace fail-stop the module
        // and hand the batch to `fail_stop`, which leaks it; no fail-stop path returns or drops a lent buffer
        if status == NVSTX_E_PANIC {
            return Err(self.fail_stop(batch));
        }
        if status != NVSTX_OK {
            // refused, not accepted: no completion is owed and nothing is outstanding
            return back(CAbiError::Provider(status), batch);
        }
        let mut cancelled_at: Option<Instant> = None;
        loop {
            match self.poll_for(poll, op_id) {
                Err(()) => return Err(self.fail_stop(batch)),
                Ok(Some(done)) => {
                    if done.status != NVSTX_OK {
                        return back(CAbiError::Provider(done.status), batch);
                    }
                    // out_len is the provider's word; a caller slices its outputs with it, so a count above what the
                    // batch could hold is a provider defect, refused here and never handed on (the completion arrived,
                    // so nothing is outstanding)
                    let capacity: u64 = batch.outputs.iter().map(|b| b.len() as u64).sum();
                    if u64::from(done.out_len) > capacity {
                        return back(CAbiError::Provider(abi::NVSTX_E_INTERNAL), batch);
                    }
                    return Ok((batch, done.out_len));
                }
                Ok(None) => {}
            }
            let now = Instant::now();
            match cancelled_at {
                None if now >= deadline => {
                    // SAFETY: ownership: `ctx` is this module's instance. bounds: plain values. aliasing: none.
                    // lifetime: the instance is live. A cancel only asks; the completion is still owed.
                    let _ = unsafe { cancel(self.ctx, op_id) };
                    cancelled_at = Some(now);
                }
                Some(t) if now >= t + CANCEL_GRACE => {
                    return Err(self.fail_stop(batch));
                }
                _ => {}
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Polls once for `op_id`'s completion. `Err(())` means the provider fail-stopped.
    fn poll_for(&self, poll: abi::PollFn, op_id: u64) -> Result<Option<BasicCompletion>, ()> {
        let mut records = [BasicCompletion::default(); 16];
        let mut n: u32 = 0;
        // SAFETY: ownership: `records` and `n` are locals the provider writes. bounds: `max` is the array's length in
        // records, and each record the provider writes is a 16-byte BasicCompletion, because `load` admitted only a
        // family in BASIC_RECORD_FAMILIES (checked before init); a count above `max` fail-stops below. aliasing: no
        // other reference to them during the call. lifetime: both outlive the call.
        let status = unsafe {
            poll(
                self.ctx,
                records.as_mut_ptr().cast::<c_void>(),
                records.len() as u32,
                &mut n,
            )
        };
        // a count above the array it was given is a provider defect: its records cannot be trusted, so it fail-stops
        if status != NVSTX_OK || n as usize > records.len() {
            return Err(());
        }
        Ok(records
            .iter()
            .take(n as usize)
            .find(|c| c.op_id == op_id)
            .copied())
    }

    /// Marks the module fail-stopped and leaks the lent batch and the descriptor arrays, which the provider may still
    /// reference: the outer vectors are leaked whole, so no buffer inside them is ever dropped, and the module keeps no
    /// descriptor allocation that its own drop could free.
    fn fail_stop(&mut self, batch: LentBatch) -> LentError {
        self.fail_stopped.store(true, Ordering::Release);
        // the byte count comes from the module's own descriptors of this batch, never through the lent buffers, which
        // the provider may still be using
        let desc_bytes = ((self.in_desc.capacity() + self.out_desc.capacity())
            * std::mem::size_of::<ProviderBuf>()) as u64;
        let buf_bytes: u64 = self
            .in_desc
            .iter()
            .chain(&self.out_desc)
            .map(|d| d.len)
            .fold(0u64, u64::saturating_add);
        let leaked_bytes = buf_bytes.saturating_add(desc_bytes);
        // SEAM-16 INV-EXT-30: leaked before anything else runs (the tally, the event), so an unwind out of a log
        // subscriber has nothing the provider may still hold to drop, here or in the module's own drop
        let LentBatch { inputs, outputs } = batch;
        let _: &mut [Box<[u8]>] = inputs.leak();
        let _: &mut [Box<[u8]>] = outputs.leak();
        let _: &mut [ProviderBuf] = std::mem::take(&mut self.in_desc).leak();
        let _: &mut [ProviderBuf] = std::mem::take(&mut self.out_desc).leak();
        let (family_batches, family_bytes) = {
            let mut tally = leaks();
            let e = tally.entry(self.family.clone()).or_insert((0, 0));
            e.0 += 1;
            e.1 = e.1.saturating_add(leaked_bytes);
            *e
        };
        let capped_now = family_batches >= LEAK_CAP_BATCHES || family_bytes >= LEAK_CAP_BYTES;
        if capped_now {
            ANY_CAPPED.store(true, Ordering::Release);
        }
        let (code, kind, retry, effect) = leak_err_fields(capped_now);
        // SEAM-20 INV-ERR-37: the event carries SEAM-18's `err` object with the registered code and kind
        tracing::error!(
            err.code = code,
            err.kind = kind,
            err.retry = retry,
            err.effect = effect,
            family = %self.family,
            leaked_bytes,
            family_leaked_batches = family_batches,
            family_leaked_bytes = family_bytes,
            cap_batches = LEAK_CAP_BATCHES,
            cap_bytes = LEAK_CAP_BYTES,
            "provider fail-stopped: its lent batch is leaked, never freed; the family is refused once the cap is reached"
        );
        LentError {
            error: CAbiError::FailStopped,
            returned: None,
        }
    }
}

impl Drop for CAbiModule {
    fn drop(&mut self) {
        // A fail-stopped provider is never called again. Otherwise release the instance; the library stays loaded.
        if self.is_fail_stopped() {
            return;
        }
        if let Some(fini) = self.table.fini {
            // SAFETY: ownership: `ctx` is this module's instance, released here. bounds: plain value. aliasing: no
            // batch is in flight (run_batch returns only after the completion or a fail-stop). lifetime: the library
            // is never unloaded.
            let _ = unsafe { fini(self.ctx) };
        }
    }
}

/// The most bytes of a provider's `describe` text the host reads; a longer text is the provider's
/// `NVSTX_E_LIMIT_EXCEEDED`.
pub const MAX_DESCRIBE_BYTES: usize = 512;

/// Calls a provider's `describe` into a zeroed [`MAX_DESCRIBE_BYTES`] buffer and returns its text: the bytes before the
/// first NUL (the ABI returns no length; the shim writes the text and nothing else). The status is the provider's
/// refusal (`NVSTX_E_PANIC` when it fail-stopped), or `NVSTX_E_INTERNAL` for text that is empty, not UTF-8 or holds a
/// control character.
fn read_describe(f: abi::DescribeFn) -> Result<String, Status> {
    let mut out = [0u8; MAX_DESCRIBE_BYTES];
    // SAFETY: ownership: `out` is a local the provider writes. bounds: `out_size` is the array's exact length, and the
    // shim writes only when its text fits. aliasing: no other reference to `out` exists during the call. lifetime:
    // `out` outlives the call, and the provider keeps no pointer to it (describe is synchronous).
    let status = unsafe { f(out.as_mut_ptr().cast::<c_void>(), out.len() as u64) };
    if status != NVSTX_OK {
        return Err(status);
    }
    let len = out.iter().position(|b| *b == 0).unwrap_or(out.len());
    // the provider's text becomes a log field: printable UTF-8 only, so it can never break or forge a log line
    match std::str::from_utf8(out.get(..len).unwrap_or_default()) {
        Ok(text) if !text.is_empty() && !text.chars().any(char::is_control) => Ok(text.to_owned()),
        _ => Err(abi::NVSTX_E_INTERNAL),
    }
}

/// Whether the mapping that contains `addr` in `/proc/self/maps` is backed by `file` (same device and inode).
fn mapped_from(addr: usize, file: &File) -> Result<bool, String> {
    use std::os::unix::fs::MetadataExt;
    let md = file.metadata().map_err(|e| e.to_string())?;
    let (dev, ino) = (md.dev(), md.ino());
    // libc's own decoding of st_dev (glibc's gnu_dev_major / gnu_dev_minor, with their 32-bit masks)
    let (major, minor) = (u64::from(libc::major(dev)), u64::from(libc::minor(dev)));
    let maps = std::fs::read_to_string("/proc/self/maps").map_err(|e| e.to_string())?;
    for line in maps.lines() {
        let mut f = line.split_whitespace();
        let (Some(range), Some(_perms), Some(_offset), Some(devs), Some(inode)) =
            (f.next(), f.next(), f.next(), f.next(), f.next())
        else {
            continue;
        };
        let Some((lo, hi)) = range.split_once('-') else {
            continue;
        };
        let (Ok(lo), Ok(hi)) = (usize::from_str_radix(lo, 16), usize::from_str_radix(hi, 16))
        else {
            continue;
        };
        if addr < lo || addr >= hi {
            continue;
        }
        let Some((ma, mi)) = devs.split_once(':') else {
            return Ok(false);
        };
        let (Ok(ma), Ok(mi), Ok(inode)) = (
            u64::from_str_radix(ma, 16),
            u64::from_str_radix(mi, 16),
            inode.parse::<u64>(),
        ) else {
            return Ok(false);
        };
        return Ok(ma == major && mi == minor && inode == ino);
    }
    Ok(false)
}

fn desc(ptr: *const u8, len: usize) -> ProviderBuf {
    ProviderBuf {
        ptr: ptr as usize as u64,
        len: len as u64,
        class_tag: 0,
        flags: 0,
    }
}

fn dlerror_text() -> String {
    // SAFETY: ownership: dlerror returns a thread-local string owned by libc. bounds: read up to its NUL. aliasing:
    // copied at once. lifetime: valid until the next dl* call on this thread, and copied before any.
    let e = unsafe { libc::dlerror() };
    if e.is_null() {
        return "unknown".into();
    }
    // SAFETY: ownership: the libc string above. bounds: NUL-terminated (dlerror's contract). aliasing: only read.
    // lifetime: copied into a String before any further dl* call.
    unsafe { CStr::from_ptr(e) }.to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good() -> ProviderApiV1 {
        extern "C" fn d(_: *mut c_void, _: u64) -> Status {
            0
        }
        extern "C" fn i(_: *const c_void, _: u64, _: *mut ProviderCtx) -> Status {
            0
        }
        extern "C" fn s(
            _: ProviderCtx,
            _: *const ProviderBuf,
            _: u32,
            _: *const ProviderBuf,
            _: u32,
            _: u64,
        ) -> Status {
            0
        }
        extern "C" fn p(_: ProviderCtx, _: *mut c_void, _: u32, _: *mut u32) -> Status {
            0
        }
        extern "C" fn c(_: ProviderCtx, _: u64) -> Status {
            0
        }
        extern "C" fn f(_: ProviderCtx) -> Status {
            0
        }
        let mut t = ProviderApiV1::zeroed();
        t.hdr.struct_size = abi::TABLE_SIZE;
        t.hdr.struct_version = abi::TABLE_STRUCT_VERSION;
        t.family[..18].copy_from_slice(b"nv-stx.test.xor.v1");
        t.family_major = 1;
        t.describe = Some(d as abi::DescribeFn);
        t.init = Some(i as abi::InitFn);
        t.submit_batch = Some(s as abi::SubmitFn);
        t.poll = Some(p as abi::PollFn);
        t.cancel = Some(c as abi::CancelFn);
        t.fini = Some(f as abi::FiniFn);
        t
    }

    /// CT-EXT-93 (backing-inode check): code mapped from one file is refused against another file (DENY), and accepted
    /// against the file it is mapped from (PRESERVE), so the check can neither pass everything nor refuse everything.
    #[test]
    fn ct_ext_93_mapped_from_refuses_another_file_and_accepts_its_own() {
        let addr = ct_ext_93_mapped_from_refuses_another_file_and_accepts_its_own as fn() as usize;
        let exe = std::env::current_exe().expect("current_exe");
        let own = File::open(&exe).expect("open the test binary");
        assert_eq!(
            mapped_from(addr, &own),
            Ok(true),
            "PRESERVE: the test binary maps this function"
        );
        let other = File::open("/proc/self/maps").expect("open another file");
        assert_eq!(
            mapped_from(addr, &other),
            Ok(false),
            "DENY: another file is not the backing file"
        );
        // an address no mapping holds is refused too
        assert_eq!(mapped_from(0, &own), Ok(false), "DENY: an unmapped address");
    }

    /// `describe` through the test double's table: ALLOW the text the double writes comes back; DENY a refusal (the
    /// provider's status, `NVSTX_E_PANIC` included), text that is not UTF-8, holds a control character or is empty.
    #[test]
    fn read_describe_returns_the_providers_text_and_refuses_what_is_not_text() {
        extern "C" fn text(out: *mut c_void, size: u64) -> Status {
            let d = b"double; kernel=scalar";
            assert!(size as usize >= d.len());
            // SAFETY: ownership: `out` is the host's buffer, lent for this call; `d` is a static. bounds: `size` >=
            // d.len() bytes (asserted above). aliasing: a static and the host's local array never overlap. lifetime:
            // both outlive the copy.
            unsafe { std::ptr::copy_nonoverlapping(d.as_ptr(), out.cast::<u8>(), d.len()) };
            NVSTX_OK
        }
        fn write(out: *mut c_void, d: &[u8]) -> Status {
            // SAFETY: ownership: `out` is the host's buffer, lent for this call; `d` is a static. bounds: every
            // caller's `d` is shorter than MAX_DESCRIBE_BYTES, the host's buffer. aliasing: a static and the host's
            // local array never overlap. lifetime: both outlive the copy.
            unsafe { std::ptr::copy_nonoverlapping(d.as_ptr(), out.cast::<u8>(), d.len()) };
            NVSTX_OK
        }
        extern "C" fn not_utf8(out: *mut c_void, _: u64) -> Status {
            write(out, &[0xff, 0xfe])
        }
        extern "C" fn control(out: *mut c_void, _: u64) -> Status {
            write(out, b"forged\nline")
        }
        extern "C" fn empty(_: *mut c_void, _: u64) -> Status {
            NVSTX_OK
        }
        extern "C" fn refused(_: *mut c_void, _: u64) -> Status {
            abi::NVSTX_E_LIMIT_EXCEEDED
        }
        extern "C" fn panicked(_: *mut c_void, _: u64) -> Status {
            NVSTX_E_PANIC
        }
        let mut t = good();
        t.describe = Some(text as abi::DescribeFn);
        assert_eq!(
            read_describe(t.describe.unwrap()),
            Ok("double; kernel=scalar".to_owned())
        );
        let denied: [(&str, abi::DescribeFn, Status); 5] = [
            (
                "not UTF-8",
                not_utf8 as abi::DescribeFn,
                abi::NVSTX_E_INTERNAL,
            ),
            (
                "control character",
                control as abi::DescribeFn,
                abi::NVSTX_E_INTERNAL,
            ),
            ("empty", empty as abi::DescribeFn, abi::NVSTX_E_INTERNAL),
            (
                "refused",
                refused as abi::DescribeFn,
                abi::NVSTX_E_LIMIT_EXCEEDED,
            ),
            ("panicked", panicked as abi::DescribeFn, NVSTX_E_PANIC),
        ];
        for (why, f, want) in denied {
            assert_eq!(read_describe(f), Err(want), "{why}");
        }
    }

    /// CT-EXT-93 (table rules): every §3.19.4 refusal, each beside the valid table it differs from.
    #[test]
    fn ct_ext_93_table_validation_refuses_each_broken_rule() {
        assert_eq!(validate_table(&good()), Ok("nv-stx.test.xor.v1".into()));
        type Break = fn(&mut ProviderApiV1);
        let cases: [(&str, Break); 9] = [
            ("struct_size", |t| t.hdr.struct_size = 160),
            ("struct_version", |t| t.hdr.struct_version = 2),
            ("required flag", |t| t.hdr.required_flags = 1 << 63),
            ("reserved0", |t| t.reserved0 = 1),
            ("reserved1", |t| t.reserved1[31] = 1),
            ("no NUL", |t| t.family = [b'a'; 64]),
            ("empty family", |t| t.family = [0; 64]),
            ("missing poll", |t| t.poll = None),
            ("missing fini", |t| t.fini = None),
        ];
        for (name, break_it) in cases {
            let mut t = good();
            break_it(&mut t);
            assert!(
                matches!(validate_table(&t), Err(CAbiError::BadTable(_))),
                "{name}"
            );
        }
    }
}
