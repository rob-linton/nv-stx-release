//! The provider C ABI v1 boundary (SEAM-16 §3.19.4; `schemas/ffi/ext-provider-abi.v1.h`): `#[repr(C)]` mirrors of the
//! header's types, the trampolines a provider library exports, and [`export_provider!`](crate::export_provider).
//!
//! The only module of this crate where `unsafe` is allowed. Every `unsafe` block carries a `// SAFETY:` comment with
//! the ownership, bounds, aliasing and lifetime clauses (SEAM-01 INV-WS-04, SEAM-10 §3.15).
//!
//! The model is synchronous: a provider processes an accepted batch inside `submit_batch` and the shim queues its
//! completion record, which the host collects with `poll`. The host's buffers are therefore borrowed only for the
//! duration of the `submit_batch` call and never retained, which is stricter than the ABI's rule (borrowed until the
//! operation's completion). A provider may also answer `Pending`. This prototype has no way to deliver a later
//! completion, so a `Pending` batch never completes: the host cancels it, waits, fail-stops the module and keeps the
//! buffers pinned (§3.19.4). Only the CT-EXT-94 hang fixture uses it. An asynchronous completion path is out of scope
//! until a family needs one.

use std::any::Any;
use std::collections::VecDeque;
use std::ffi::c_void;
use std::mem::MaybeUninit;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use abi::{
    BasicCompletion, Hdr, MAX_BUFS, NVSTX_E_ABI_MISMATCH, NVSTX_E_BUSY, NVSTX_E_INTERNAL,
    NVSTX_E_INVALID_ARGUMENT, NVSTX_E_LIMIT_EXCEEDED, NVSTX_E_NOT_CANCELLABLE, NVSTX_E_PANIC,
    NVSTX_E_STALE_HANDLE, NVSTX_OK, ProviderApiV1, ProviderBuf, ProviderCtx, Status,
};

/// `#[repr(C)]` mirrors of `schemas/ffi/ext-provider-abi.v1.h` and the SEAM-10 types it uses
/// (`native/include/nvstx_common.h`). Sizes and offsets are asserted at compile time and compared with the golden
/// `schemas/ffi/ext-provider-abi.v1.layout.json` by this crate's tests (the third source beside C11 and C++17,
/// CT-EXT-86).
pub mod abi {
    use std::ffi::{CStr, c_void};
    use std::mem::{offset_of, size_of};

    /// `nvstx_status_t`: 0 is the only success (SEAM-10 §3.5).
    pub type Status = i32;
    /// Success.
    pub const NVSTX_OK: Status = 0;
    /// A null or malformed argument.
    pub const NVSTX_E_INVALID_ARGUMENT: Status = -1;
    /// A context that names no live instance.
    pub const NVSTX_E_STALE_HANDLE: Status = -3;
    /// A wrong ABI major, a newer minor, or an unknown required flag.
    pub const NVSTX_E_ABI_MISMATCH: Status = -5;
    /// An operation the provider does not offer.
    pub const NVSTX_E_UNSUPPORTED: Status = -10;
    /// A bound exceeded (too many buffers, an output too small).
    pub const NVSTX_E_LIMIT_EXCEEDED: Status = -12;
    /// The instance still has an operation in flight.
    pub const NVSTX_E_BUSY: Status = -23;
    /// The operation cannot be cancelled; its completion is still owed.
    pub const NVSTX_E_NOT_CANCELLABLE: Status = -24;
    /// A provider defect.
    pub const NVSTX_E_INTERNAL: Status = -61;
    /// A Rust panic was caught at an export: the provider library is fail-stopped (SEAM-10 0.7, SEAM-16 §3.19.4).
    pub const NVSTX_E_PANIC: Status = -63;

    /// `NVSTX_PROVIDER_ABI_MAJOR`.
    pub const ABI_MAJOR: u32 = 1;
    /// `NVSTX_PROVIDER_ABI_MINOR`.
    pub const ABI_MINOR: u32 = 0;
    /// The `required_flags` bits v1.0 knows: none. Any set bit is refused, never stripped (SEAM-10 §3.3).
    pub const KNOWN_REQUIRED_FLAGS: u64 = 0;
    /// The table's `hdr.struct_version` in v1.0.
    pub const TABLE_STRUCT_VERSION: u32 = 1;
    /// `sizeof(nvstx_provider_api_v1_t)`.
    pub const TABLE_SIZE: u32 = 168;
    /// At most this many buffers on either side of one batch (a shim bound, not an ABI rule).
    pub const MAX_BUFS: u32 = 1024;
    /// The one symbol a provider library exports.
    pub const QUERY_SYMBOL: &CStr = c"nvstx_provider_query_v1";

    /// `nvstx_hdr_t` (SEAM-10 §3.3).
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Hdr {
        /// `struct_size`.
        pub struct_size: u32,
        /// `struct_version`.
        pub struct_version: u32,
        /// `required_flags`: unknown bits are refused.
        pub required_flags: u64,
    }

    /// `nvstx_provider_ctx_t`: an opaque context, owned by the host.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct ProviderCtx {
        /// `hi`.
        pub hi: u64,
        /// `lo`.
        pub lo: u64,
    }

    /// `nvstx_provider_buf_t`: a borrowed buffer.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct ProviderBuf {
        /// Address.
        pub ptr: u64,
        /// Length in bytes.
        pub len: u64,
        /// SEAM-09 buffer class.
        pub class_tag: u32,
        /// Flags (none defined in v1.0).
        pub flags: u32,
    }

    /// The completion record of the families that adopt the shim's synchronous model, the test family
    /// `nv-stx.test.xor.v1` among them. A completion record is family-defined (SEAM-16 0.19 §3.19.4); this one is
    /// written once per accepted `submit_batch`, and after it the provider holds no pointer into that batch.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct BasicCompletion {
        /// The `op_id` given to `submit_batch`.
        pub op_id: u64,
        /// The operation's status (0 = success).
        pub status: Status,
        /// Bytes written to the batch's outputs.
        pub out_len: u32,
    }

    /// `describe`.
    pub type DescribeFn = unsafe extern "C" fn(out: *mut c_void, out_size: u64) -> Status;
    /// `init`.
    pub type InitFn =
        unsafe extern "C" fn(cfg: *const c_void, cfg_len: u64, ctx: *mut ProviderCtx) -> Status;
    /// `submit_batch`.
    pub type SubmitFn = unsafe extern "C" fn(
        ctx: ProviderCtx,
        input: *const ProviderBuf,
        n_in: u32,
        output: *const ProviderBuf,
        n_out: u32,
        op_id: u64,
    ) -> Status;
    /// `poll`.
    pub type PollFn = unsafe extern "C" fn(
        ctx: ProviderCtx,
        completions: *mut c_void,
        max: u32,
        n: *mut u32,
    ) -> Status;
    /// `cancel`.
    pub type CancelFn = unsafe extern "C" fn(ctx: ProviderCtx, op_id: u64) -> Status;
    /// `fini`.
    pub type FiniFn = unsafe extern "C" fn(ctx: ProviderCtx) -> Status;
    /// `nvstx_provider_query_v1`.
    pub type QueryFn = unsafe extern "C" fn(
        major: u32,
        minor: u32,
        out: *mut ProviderApiV1,
        out_size: u64,
    ) -> Status;

    /// `nvstx_provider_api_v1_t`, the provider's table. A null function pointer is `None`.
    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub struct ProviderApiV1 {
        /// `hdr`.
        pub hdr: Hdr,
        /// `family`, NUL-terminated.
        pub family: [u8; 64],
        /// `family_major`.
        pub family_major: u16,
        /// `family_minor`.
        pub family_minor: u16,
        /// `reserved0`: zero in v1.0.
        pub reserved0: u32,
        /// `reserved1`: zero in v1.0.
        pub reserved1: [u8; 32],
        /// `describe`.
        pub describe: Option<DescribeFn>,
        /// `init`.
        pub init: Option<InitFn>,
        /// `submit_batch`.
        pub submit_batch: Option<SubmitFn>,
        /// `poll`.
        pub poll: Option<PollFn>,
        /// `cancel`.
        pub cancel: Option<CancelFn>,
        /// `fini`.
        pub fini: Option<FiniFn>,
    }

    impl ProviderApiV1 {
        /// The all-zero table a refused query leaves behind (§3.19.4).
        pub const fn zeroed() -> Self {
            ProviderApiV1 {
                hdr: Hdr {
                    struct_size: 0,
                    struct_version: 0,
                    required_flags: 0,
                },
                family: [0; 64],
                family_major: 0,
                family_minor: 0,
                reserved0: 0,
                reserved1: [0; 32],
                describe: None,
                init: None,
                submit_batch: None,
                poll: None,
                cancel: None,
                fini: None,
            }
        }
    }

    /// `NVSTX_PROVIDER_EC_FAMILY`: the contract family of erasure coding over lent buffers (S4.12; the XO's ruling of
    /// 12 November 2026 under OD-EXT-03 interim (b)). Its completion record is [`BasicCompletion`]; every batch's
    /// first input is one [`EcReqV1`] (header `ext-provider-abi.v1.h`, "nv-stx.ec.v1").
    pub const EC_FAMILY: &str = "nv-stx.ec.v1";
    /// The family's major version.
    pub const EC_FAMILY_MAJOR: u16 = 1;
    /// The family's minor version.
    pub const EC_FAMILY_MINOR: u16 = 0;
    /// `NVSTX_PROVIDER_EC_OP_QUERY`: the one output receives the provider's `coding_scheme` and
    /// `coding_matrix_version`, two little-endian u16 (`out_len` 4).
    pub const EC_OP_QUERY: u32 = 1;
    /// `NVSTX_PROVIDER_EC_OP_ENCODE`: inputs the `k` data fragments, outputs the `m` parity fragments.
    pub const EC_OP_ENCODE: u32 = 2;
    /// `NVSTX_PROVIDER_EC_OP_RECONSTRUCT`: inputs the fragments `present` names (ascending, at least `k`), outputs the
    /// `k` data fragments.
    pub const EC_OP_RECONSTRUCT: u32 = 3;
    /// `sizeof(nvstx_provider_ec_req_v1_t)`.
    pub const EC_REQ_SIZE: u32 = 48;
    /// `nvstx_provider_ec_req_v1_t`'s `hdr.struct_version` in v1.0.
    pub const EC_REQ_STRUCT_VERSION: u32 = 1;
    /// The most fragments (`k + m`) one request names: the width of `present`.
    pub const EC_MAX_FRAGMENTS: usize = 64;

    /// `nvstx_provider_ec_req_v1_t`: the request of one `nv-stx.ec.v1` batch, lent as the batch's first input.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct EcReqV1 {
        /// `hdr`: `struct_size` [`EC_REQ_SIZE`], `struct_version` [`EC_REQ_STRUCT_VERSION`], no required flag.
        pub hdr: Hdr,
        /// `op`: one of `EC_OP_*`.
        pub op: u32,
        /// `coding_scheme` the caller expects (SEAM-04 §3.12); zero for a query.
        pub coding_scheme: u16,
        /// `coding_matrix_version` the caller expects; zero for a query.
        pub coding_matrix_version: u16,
        /// `k`: data fragments.
        pub k: u8,
        /// `m`: parity fragments.
        pub m: u8,
        /// `reserved0`: zero in v1.0.
        pub reserved0: [u8; 6],
        /// `present`: bit `i` set when fragment `i` is an input (reconstruct only; zero otherwise).
        pub present: u64,
        /// `fragment_len`: the length of every fragment of the batch (zero for a query).
        pub fragment_len: u64,
    }

    impl EcReqV1 {
        /// A request of `op` with the v1.0 header.
        pub const fn new(op: u32) -> Self {
            EcReqV1 {
                hdr: Hdr {
                    struct_size: EC_REQ_SIZE,
                    struct_version: EC_REQ_STRUCT_VERSION,
                    required_flags: 0,
                },
                op,
                coding_scheme: 0,
                coding_matrix_version: 0,
                k: 0,
                m: 0,
                reserved0: [0; 6],
                present: 0,
                fragment_len: 0,
            }
        }

        /// The request's bytes, laid out as the header lays the struct out on the LP64 little-endian targets.
        pub fn to_bytes(&self) -> [u8; EC_REQ_SIZE as usize] {
            let mut b = [0u8; EC_REQ_SIZE as usize];
            b[0..4].copy_from_slice(&self.hdr.struct_size.to_le_bytes());
            b[4..8].copy_from_slice(&self.hdr.struct_version.to_le_bytes());
            b[8..16].copy_from_slice(&self.hdr.required_flags.to_le_bytes());
            b[16..20].copy_from_slice(&self.op.to_le_bytes());
            b[20..22].copy_from_slice(&self.coding_scheme.to_le_bytes());
            b[22..24].copy_from_slice(&self.coding_matrix_version.to_le_bytes());
            b[24] = self.k;
            b[25] = self.m;
            b[26..32].copy_from_slice(&self.reserved0);
            b[32..40].copy_from_slice(&self.present.to_le_bytes());
            b[40..48].copy_from_slice(&self.fragment_len.to_le_bytes());
            b
        }

        /// The request in `b`, or `None` unless `b` is exactly one v1.0 request: its size, `struct_size` and
        /// `struct_version`, no required flag (an unknown one is refused, never stripped) and zero reserved bytes.
        pub fn from_bytes(b: &[u8]) -> Option<Self> {
            let b: &[u8; EC_REQ_SIZE as usize] = b.try_into().ok()?;
            let u16_at = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
            let u32_at = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
            let u64_at = |i: usize| {
                let mut x = [0u8; 8];
                x.copy_from_slice(&b[i..i + 8]);
                u64::from_le_bytes(x)
            };
            let mut reserved0 = [0u8; 6];
            reserved0.copy_from_slice(&b[26..32]);
            let r = EcReqV1 {
                hdr: Hdr {
                    struct_size: u32_at(0),
                    struct_version: u32_at(4),
                    required_flags: u64_at(8),
                },
                op: u32_at(16),
                coding_scheme: u16_at(20),
                coding_matrix_version: u16_at(22),
                k: b[24],
                m: b[25],
                reserved0,
                present: u64_at(32),
                fragment_len: u64_at(40),
            };
            (r.hdr.struct_size == EC_REQ_SIZE
                && r.hdr.struct_version == EC_REQ_STRUCT_VERSION
                && r.hdr.required_flags & !KNOWN_REQUIRED_FLAGS == 0
                && r.reserved0 == [0; 6])
                .then_some(r)
        }
    }

    const _: () = assert!(size_of::<Hdr>() == 16);
    const _: () = assert!(size_of::<EcReqV1>() == EC_REQ_SIZE as usize);
    const _: () = assert!(offset_of!(EcReqV1, op) == 16);
    const _: () = assert!(offset_of!(EcReqV1, present) == 32);
    const _: () = assert!(size_of::<ProviderCtx>() == 16);
    const _: () = assert!(size_of::<ProviderBuf>() == 24);
    const _: () = assert!(size_of::<BasicCompletion>() == 16);
    const _: () = assert!(size_of::<ProviderApiV1>() == TABLE_SIZE as usize);
    const _: () = assert!(offset_of!(ProviderApiV1, family) == 16);
    const _: () = assert!(offset_of!(ProviderApiV1, reserved1) == 88);
    const _: () = assert!(offset_of!(ProviderApiV1, describe) == 120);
    const _: () = assert!(offset_of!(ProviderApiV1, fini) == 160);

    /// Every `<struct>.sizeof` and `<struct>.<field>` of the golden, as this crate's mirrors lay them out.
    pub fn layout() -> Vec<(&'static str, usize)> {
        vec![
            ("nvstx_provider_ctx_t.sizeof", size_of::<ProviderCtx>()),
            ("nvstx_provider_ctx_t.hi", offset_of!(ProviderCtx, hi)),
            ("nvstx_provider_ctx_t.lo", offset_of!(ProviderCtx, lo)),
            ("nvstx_provider_buf_t.sizeof", size_of::<ProviderBuf>()),
            ("nvstx_provider_buf_t.ptr", offset_of!(ProviderBuf, ptr)),
            ("nvstx_provider_buf_t.len", offset_of!(ProviderBuf, len)),
            (
                "nvstx_provider_buf_t.class_tag",
                offset_of!(ProviderBuf, class_tag),
            ),
            ("nvstx_provider_buf_t.flags", offset_of!(ProviderBuf, flags)),
            ("nvstx_provider_api_v1_t.sizeof", size_of::<ProviderApiV1>()),
            (
                "nvstx_provider_api_v1_t.hdr",
                offset_of!(ProviderApiV1, hdr),
            ),
            (
                "nvstx_provider_api_v1_t.family",
                offset_of!(ProviderApiV1, family),
            ),
            (
                "nvstx_provider_api_v1_t.family_major",
                offset_of!(ProviderApiV1, family_major),
            ),
            (
                "nvstx_provider_api_v1_t.family_minor",
                offset_of!(ProviderApiV1, family_minor),
            ),
            (
                "nvstx_provider_api_v1_t.reserved0",
                offset_of!(ProviderApiV1, reserved0),
            ),
            (
                "nvstx_provider_api_v1_t.reserved1",
                offset_of!(ProviderApiV1, reserved1),
            ),
            (
                "nvstx_provider_api_v1_t.describe",
                offset_of!(ProviderApiV1, describe),
            ),
            (
                "nvstx_provider_api_v1_t.init",
                offset_of!(ProviderApiV1, init),
            ),
            (
                "nvstx_provider_api_v1_t.submit_batch",
                offset_of!(ProviderApiV1, submit_batch),
            ),
            (
                "nvstx_provider_api_v1_t.poll",
                offset_of!(ProviderApiV1, poll),
            ),
            (
                "nvstx_provider_api_v1_t.cancel",
                offset_of!(ProviderApiV1, cancel),
            ),
            (
                "nvstx_provider_api_v1_t.fini",
                offset_of!(ProviderApiV1, fini),
            ),
            ("nvstx_provider_ec_req_v1_t.sizeof", size_of::<EcReqV1>()),
            ("nvstx_provider_ec_req_v1_t.hdr", offset_of!(EcReqV1, hdr)),
            ("nvstx_provider_ec_req_v1_t.op", offset_of!(EcReqV1, op)),
            (
                "nvstx_provider_ec_req_v1_t.coding_scheme",
                offset_of!(EcReqV1, coding_scheme),
            ),
            (
                "nvstx_provider_ec_req_v1_t.coding_matrix_version",
                offset_of!(EcReqV1, coding_matrix_version),
            ),
            ("nvstx_provider_ec_req_v1_t.k", offset_of!(EcReqV1, k)),
            ("nvstx_provider_ec_req_v1_t.m", offset_of!(EcReqV1, m)),
            (
                "nvstx_provider_ec_req_v1_t.reserved0",
                offset_of!(EcReqV1, reserved0),
            ),
            (
                "nvstx_provider_ec_req_v1_t.present",
                offset_of!(EcReqV1, present),
            ),
            (
                "nvstx_provider_ec_req_v1_t.fragment_len",
                offset_of!(EcReqV1, fragment_len),
            ),
        ]
    }
}

/// What a provider did with an accepted batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Submitted {
    /// Done inside the call: the shim queues the completion record.
    Completed {
        /// The operation's status (0 = success).
        status: Status,
        /// Bytes written to the outputs.
        out_len: u32,
    },
    /// Accepted with no completion produced. This prototype cannot deliver one later, so the host treats the batch as
    /// never completing: it cancels, waits, fail-stops the module and keeps the buffers pinned (CT-EXT-94's hang
    /// case). A real provider completes inside `submit` until an asynchronous path exists.
    Pending,
}

/// A trusted provider written in safe Rust, exported through the C ABI by [`export_provider!`](crate::export_provider).
pub trait CAbiProvider: Send + Sync + Sized + 'static {
    /// The contract family (`nv-stx.<family>.v<major>`), shorter than 64 bytes, with no NUL.
    const FAMILY: &'static str;
    /// The family's major version.
    const FAMILY_MAJOR: u16;
    /// The family's minor version.
    const FAMILY_MINOR: u16;
    /// The bytes `describe` writes.
    fn describe() -> &'static [u8];
    /// Creates an instance from the host's validated configuration bytes.
    fn init(cfg: &[u8]) -> Result<Self, Status>;
    /// Processes one batch. `inputs` and `outputs` are borrowed for this call only.
    fn submit(
        &self,
        op_id: u64,
        inputs: &[&[u8]],
        outputs: &mut [&mut [u8]],
    ) -> Result<Submitted, Status>;
    /// Asks the provider to stop `op_id`. Its completion is still owed afterwards.
    fn cancel(&self, _op_id: u64) -> Status {
        NVSTX_E_NOT_CANCELLABLE
    }
}

/// Set once a panic is caught at any export of this library. From then on every export returns `NVSTX_E_PANIC`
/// (§3.19.4: a panicking provider is fail-stopped). One per provider library, since each `cdylib` links its own copy
/// of this crate.
static FAIL_STOPPED: AtomicBool = AtomicBool::new(false);

/// Whether a panic has fail-stopped this provider library.
pub fn is_fail_stopped() -> bool {
    FAIL_STOPPED.load(Ordering::Acquire)
}

/// One live instance created by `init`.
struct Instance<P> {
    provider: P,
    completions: Mutex<VecDeque<BasicCompletion>>,
    /// Batches accepted as `Pending` whose completion has not been produced.
    pending: Mutex<u64>,
}

type Slot = Option<(u64, Arc<dyn Any + Send + Sync>)>;

/// Instances by `ctx.lo`, with the generation `ctx.hi` that a reused slot cannot match.
static SLAB: Mutex<Vec<Slot>> = Mutex::new(Vec::new());
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn instance<P: CAbiProvider>(ctx: ProviderCtx) -> Option<Arc<Instance<P>>> {
    let slab = lock(&SLAB);
    let (generation, any) = slab.get(usize::try_from(ctx.lo).ok()?)?.as_ref()?;
    if *generation != ctx.hi {
        return None;
    }
    Arc::clone(any).downcast::<Instance<P>>().ok()
}

/// Runs one export body: refuses after a fail-stop, and turns a panic into `NVSTX_E_PANIC` plus the fail-stop latch,
/// so no unwind crosses the ABI (MVP §4 L292).
fn guard(body: impl FnOnce() -> Status) -> Status {
    if is_fail_stopped() {
        return NVSTX_E_PANIC;
    }
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(status) => status,
        Err(payload) => {
            FAIL_STOPPED.store(true, Ordering::Release);
            // the payload's own Drop could panic again, here, with no catch_unwind around it, and abort the host:
            // leak it instead (once per library, which is fail-stopped from now on)
            let _ = Box::leak(payload);
            NVSTX_E_PANIC
        }
    }
}

fn table<P: CAbiProvider>() -> Option<ProviderApiV1> {
    let name = P::FAMILY.as_bytes();
    if name.is_empty() || name.len() >= 64 || name.contains(&0) {
        return None;
    }
    let mut family = [0u8; 64];
    family[..name.len()].copy_from_slice(name);
    Some(ProviderApiV1 {
        hdr: Hdr {
            struct_size: abi::TABLE_SIZE,
            struct_version: abi::TABLE_STRUCT_VERSION,
            required_flags: 0,
        },
        family,
        family_major: P::FAMILY_MAJOR,
        family_minor: P::FAMILY_MINOR,
        reserved0: 0,
        reserved1: [0; 32],
        describe: Some(tr_describe::<P> as abi::DescribeFn),
        init: Some(tr_init::<P> as abi::InitFn),
        submit_batch: Some(tr_submit::<P> as abi::SubmitFn),
        poll: Some(tr_poll::<P> as abi::PollFn),
        cancel: Some(tr_cancel::<P> as abi::CancelFn),
        fini: Some(tr_fini::<P> as abi::FiniFn),
    })
}

/// The body of `nvstx_provider_query_v1` for provider `P` (§3.19.4): a wrong major or a newer minor returns
/// `NVSTX_E_ABI_MISMATCH` and zeroes `*out`; an `out_size` below the v1 table returns `NVSTX_E_INVALID_ARGUMENT`.
///
/// # Safety
///
/// `out` is null or points to at least `out_size` writable bytes.
pub unsafe fn query<P: CAbiProvider>(
    major: u32,
    minor: u32,
    out: *mut ProviderApiV1,
    out_size: u64,
) -> Status {
    guard(|| {
        if out.is_null() || out_size < u64::from(abi::TABLE_SIZE) {
            return NVSTX_E_INVALID_ARGUMENT;
        }
        let (t, status) = if major != abi::ABI_MAJOR || minor > abi::ABI_MINOR {
            (ProviderApiV1::zeroed(), NVSTX_E_ABI_MISMATCH)
        } else {
            match table::<P>() {
                Some(t) => (t, NVSTX_OK),
                None => (ProviderApiV1::zeroed(), NVSTX_E_INTERNAL),
            }
        };
        // SAFETY: ownership: `*out` is the host's table storage, written once here. bounds: `out` is non-null and the
        // host gave at least TABLE_SIZE bytes (checked above). aliasing: the host holds no reference to the storage
        // during the call. lifetime: the write completes before the call returns; `write_unaligned` needs no
        // alignment.
        unsafe { out.write_unaligned(t) };
        status
    })
}

/// A borrowed input buffer as a slice, or `None` for a null pointer with a length or an impossible length.
fn borrow_in<'a>(b: &ProviderBuf) -> Option<&'a [u8]> {
    let len = usize::try_from(b.len).ok()?;
    if len == 0 {
        return Some(&[]);
    }
    if b.ptr == 0 || len > isize::MAX as usize {
        return None;
    }
    let ptr = usize::try_from(b.ptr).ok()? as *const u8;
    // SAFETY: ownership: the host owns the buffer and lends it for this submit_batch call (§3.19.4). bounds: the host
    // guarantees `len` readable bytes at `ptr`, non-null and below isize::MAX (checked above). aliasing: inputs are
    // only read. lifetime: the slice is used only inside this call and never retained.
    Some(unsafe { std::slice::from_raw_parts(ptr, len) })
}

/// A borrowed output buffer as a mutable slice (see [`borrow_in`]).
fn borrow_out<'a>(b: &ProviderBuf) -> Option<&'a mut [u8]> {
    let len = usize::try_from(b.len).ok()?;
    if len == 0 {
        return Some(&mut []);
    }
    if b.ptr == 0 || len > isize::MAX as usize {
        return None;
    }
    let ptr = usize::try_from(b.ptr).ok()? as *mut u8;
    // SAFETY: ownership: the host owns the buffer and lends it for this submit_batch call (§3.19.4). bounds: the host
    // guarantees `len` writable bytes at `ptr`, non-null and below isize::MAX (checked above). aliasing: the host
    // passes outputs that overlap no input and no other output of the batch. lifetime: the slice is used only inside
    // this call and never retained.
    Some(unsafe { std::slice::from_raw_parts_mut(ptr, len) })
}

/// The descriptor array the host passed, as a slice.
fn descriptors<'a>(ptr: *const ProviderBuf, n: u32) -> Option<&'a [ProviderBuf]> {
    if n == 0 {
        return Some(&[]);
    }
    if ptr.is_null() || n > MAX_BUFS {
        return None;
    }
    // SAFETY: ownership: the host owns the descriptor array for this call. bounds: `n` descriptors, at most MAX_BUFS,
    // at a non-null address (checked above). aliasing: only read. lifetime: used only inside this call.
    Some(unsafe { std::slice::from_raw_parts(ptr, n as usize) })
}

extern "C" fn tr_describe<P: CAbiProvider>(out: *mut c_void, out_size: u64) -> Status {
    guard(|| {
        let d = P::describe();
        let Ok(room) = usize::try_from(out_size) else {
            return NVSTX_E_INVALID_ARGUMENT;
        };
        if out.is_null() || room < d.len() {
            return NVSTX_E_LIMIT_EXCEEDED;
        }
        // SAFETY: ownership: `out` is the host's buffer for this call. bounds: it has `out_size` >= `d.len()` bytes
        // (checked above). aliasing: `d` is this library's static data and cannot overlap the host's buffer.
        // lifetime: the copy completes before the call returns.
        unsafe { std::ptr::copy_nonoverlapping(d.as_ptr(), out.cast::<u8>(), d.len()) };
        NVSTX_OK
    })
}

extern "C" fn tr_init<P: CAbiProvider>(
    cfg: *const c_void,
    cfg_len: u64,
    ctx: *mut ProviderCtx,
) -> Status {
    guard(|| {
        let Ok(len) = usize::try_from(cfg_len) else {
            return NVSTX_E_INVALID_ARGUMENT;
        };
        if ctx.is_null() || (cfg.is_null() && len != 0) || len > isize::MAX as usize {
            return NVSTX_E_INVALID_ARGUMENT;
        }
        let cfg_bytes: &[u8] = if len == 0 {
            &[]
        } else {
            // SAFETY: ownership: the host owns the configuration bytes for this call. bounds: `len` bytes at a
            // non-null address (checked above). aliasing: only read. lifetime: `P::init` copies what it keeps.
            unsafe { std::slice::from_raw_parts(cfg.cast::<u8>(), len) }
        };
        let provider = match P::init(cfg_bytes) {
            Ok(p) => p,
            Err(s) => return if s == NVSTX_OK { NVSTX_E_INTERNAL } else { s },
        };
        let inst: Arc<dyn Any + Send + Sync> = Arc::new(Instance {
            provider,
            completions: Mutex::new(VecDeque::new()),
            pending: Mutex::new(0),
        });
        let generation = NEXT_GENERATION.fetch_add(1, Ordering::Relaxed);
        let mut slab = lock(&SLAB);
        let index = slab.iter().position(Option::is_none).unwrap_or(slab.len());
        if index == slab.len() {
            slab.push(None);
        }
        slab[index] = Some((generation, inst));
        let handle = ProviderCtx {
            hi: generation,
            lo: index as u64,
        };
        // SAFETY: ownership: `*ctx` is the host's storage for the new context. bounds: non-null (checked above), one
        // ProviderCtx. aliasing: the host holds no reference to it during the call. lifetime: written before the call
        // returns; `write_unaligned` needs no alignment.
        unsafe { ctx.write_unaligned(handle) };
        NVSTX_OK
    })
}

extern "C" fn tr_submit<P: CAbiProvider>(
    ctx: ProviderCtx,
    input: *const ProviderBuf,
    n_in: u32,
    output: *const ProviderBuf,
    n_out: u32,
    op_id: u64,
) -> Status {
    guard(|| {
        let Some(inst) = instance::<P>(ctx) else {
            return NVSTX_E_STALE_HANDLE;
        };
        if n_in > MAX_BUFS || n_out > MAX_BUFS {
            return NVSTX_E_LIMIT_EXCEEDED;
        }
        let (Some(ins), Some(outs)) = (descriptors(input, n_in), descriptors(output, n_out)) else {
            return NVSTX_E_INVALID_ARGUMENT;
        };
        // Rule (SEAM-16 0.20 §3.19.4): the dispatch path allocates nothing per batch. The slice tables live on this call's
        // stack, bounded by MAX_BUFS (checked above), and only the first n slots are written: initializing all 2 x 1024
        // slots (32 KiB) cost about 1 µs per batch in the CT-EXT-46 harness, more than the two Vecs it replaced
        let mut in_tab = [const { MaybeUninit::<&[u8]>::uninit() }; MAX_BUFS as usize];
        for (slot, b) in in_tab.iter_mut().zip(ins) {
            let Some(s) = borrow_in(b) else {
                return NVSTX_E_INVALID_ARGUMENT;
            };
            slot.write(s);
        }
        let mut out_tab = [const { MaybeUninit::<&mut [u8]>::uninit() }; MAX_BUFS as usize];
        for (slot, b) in out_tab.iter_mut().zip(outs) {
            let Some(s) = borrow_out(b) else {
                return NVSTX_E_INVALID_ARGUMENT;
            };
            slot.write(s);
        }
        let in_ptr = in_tab.as_ptr().cast::<&[u8]>();
        // SAFETY: ownership: the table is this call's stack array. bounds: its first `ins.len()` slots (at most
        // MAX_BUFS, checked above) were each written by the loop above, which returned on any failure. aliasing: the
        // table is not touched again while `inputs` lives. lifetime: `inputs` is used only inside this call.
        let inputs: &[&[u8]] = unsafe { std::slice::from_raw_parts(in_ptr, ins.len()) };
        // SAFETY: ownership: the table is this call's stack array. bounds: its first `outs.len()` slots (at most
        // MAX_BUFS) were each written above. aliasing: `outputs` is the only reference to the table while it lives, and
        // the slices it holds overlap no input or other output (the host's non-overlap rule). lifetime: used only
        // inside this call.
        let outputs: &mut [&mut [u8]] = unsafe {
            std::slice::from_raw_parts_mut(out_tab.as_mut_ptr().cast::<&mut [u8]>(), outs.len())
        };
        match inst.provider.submit(op_id, inputs, outputs) {
            Err(s) => {
                if s == NVSTX_OK {
                    NVSTX_E_INTERNAL
                } else {
                    s
                }
            }
            Ok(Submitted::Completed { status, out_len }) => {
                lock(&inst.completions).push_back(BasicCompletion {
                    op_id,
                    status,
                    out_len,
                });
                NVSTX_OK
            }
            Ok(Submitted::Pending) => {
                *lock(&inst.pending) += 1;
                NVSTX_OK
            }
        }
    })
}

extern "C" fn tr_poll<P: CAbiProvider>(
    ctx: ProviderCtx,
    completions: *mut c_void,
    max: u32,
    n: *mut u32,
) -> Status {
    guard(|| {
        let Some(inst) = instance::<P>(ctx) else {
            return NVSTX_E_STALE_HANDLE;
        };
        if n.is_null() || (max > 0 && completions.is_null()) {
            return NVSTX_E_INVALID_ARGUMENT;
        }
        let records = completions.cast::<BasicCompletion>();
        let mut queue = lock(&inst.completions);
        let mut written: u32 = 0;
        while written < max {
            let Some(c) = queue.pop_front() else {
                break;
            };
            let slot = records.wrapping_add(written as usize);
            // SAFETY: ownership: the host's completion array, lent for this call. bounds: `written` < `max`, and the
            // host's array holds `max` records. aliasing: the host holds no reference to it during the call.
            // lifetime: written before the call returns; `write_unaligned` needs no alignment.
            unsafe { slot.write_unaligned(c) };
            written += 1;
        }
        // SAFETY: ownership: the host's count storage. bounds: non-null (checked above), one u32. aliasing: no other
        // reference during the call. lifetime: written before the call returns.
        unsafe { n.write_unaligned(written) };
        NVSTX_OK
    })
}

extern "C" fn tr_cancel<P: CAbiProvider>(ctx: ProviderCtx, op_id: u64) -> Status {
    guard(|| match instance::<P>(ctx) {
        Some(inst) => inst.provider.cancel(op_id),
        None => NVSTX_E_STALE_HANDLE,
    })
}

extern "C" fn tr_fini<P: CAbiProvider>(ctx: ProviderCtx) -> Status {
    guard(|| {
        let Some(inst) = instance::<P>(ctx) else {
            return NVSTX_E_STALE_HANDLE;
        };
        // fini only when no operation is in flight (header): a pending batch or an uncollected completion keeps the
        // instance alive.
        if *lock(&inst.pending) > 0 || !lock(&inst.completions).is_empty() {
            return NVSTX_E_BUSY;
        }
        let mut slab = lock(&SLAB);
        if let Some(slot) = usize::try_from(ctx.lo).ok().and_then(|i| slab.get_mut(i)) {
            *slot = None;
        }
        NVSTX_OK
    })
}

/// Exports `nvstx_provider_query_v1` for one [`CAbiProvider`] type. Call it once, in the provider's `cdylib` crate.
///
/// The expansion holds `#[unsafe(no_mangle)]` and one `unsafe` block, so the calling crate must allow `unsafe_code`
/// where it invokes the macro; the macro never grants it. Today that is only the CT-EXT-93/94 test fixtures. How a
/// production provider crate, which SEAM-01 keeps `#![forbid(unsafe_code)]`, carries the export is part of OD-EXT-03 /
/// OD-WS-04 (an allowlisted export module per provider, or a generated provider crate).
#[macro_export]
macro_rules! export_provider {
    ($provider:ty) => {
        /// The provider C ABI v1 entry point (SEAM-16 §3.19.4), exported by `nv_stx_provider_abi::export_provider!`.
        ///
        /// # Safety
        ///
        /// `out` is null or points to at least `out_size` writable bytes (the host's contract).
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn nvstx_provider_query_v1(
            major: u32,
            minor: u32,
            out: *mut $crate::abi::ProviderApiV1,
            out_size: u64,
        ) -> $crate::abi::Status {
            // SAFETY: ownership: `out` is the host's table storage, forwarded unchanged. bounds: the caller's
            // contract above, which `query` re-checks for null and size. aliasing: the host holds no reference to the
            // storage during the call. lifetime: `query` finishes its write before returning.
            unsafe { $crate::generated::query::<$provider>(major, minor, out, out_size) }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Probe;

    impl CAbiProvider for Probe {
        const FAMILY: &'static str = "nv-stx.test.probe.v1";
        const FAMILY_MAJOR: u16 = 1;
        const FAMILY_MINOR: u16 = 0;
        fn describe() -> &'static [u8] {
            b"probe"
        }
        fn init(_cfg: &[u8]) -> Result<Self, Status> {
            Ok(Probe)
        }
        fn submit(
            &self,
            _op_id: u64,
            _inputs: &[&[u8]],
            _outputs: &mut [&mut [u8]],
        ) -> Result<Submitted, Status> {
            Err(abi::NVSTX_E_UNSUPPORTED)
        }
    }

    fn ask(major: u32, minor: u32, out_size: u64) -> (Status, ProviderApiV1) {
        let mut t = ProviderApiV1::zeroed();
        t.reserved0 = 0xFFFF_FFFF;
        // SAFETY: ownership: `t` is a local the query writes. bounds: at least TABLE_SIZE bytes, whatever `out_size`
        // claims, since `t` is a whole table. aliasing: no other reference to `t` during the call. lifetime: `t`
        // outlives the call.
        let s = unsafe { query::<Probe>(major, minor, &mut t, out_size) };
        (s, t)
    }

    /// SEAM-16 §3.19.4 (CT-EXT-93, the shim's half): a wrong major or a newer minor is NVSTX_E_ABI_MISMATCH with a
    /// zeroed table; an `out_size` below the v1 table or a null `out` is NVSTX_E_INVALID_ARGUMENT, leaving the table
    /// untouched; the paired positive fills the table.
    #[test]
    fn ct_ext_93_query_refuses_a_foreign_abi_and_a_short_table() {
        let full = u64::from(abi::TABLE_SIZE);
        let (s, t) = ask(1, 0, full);
        assert_eq!(s, NVSTX_OK);
        assert_eq!(&t.family[..20], b"nv-stx.test.probe.v1");
        assert_eq!(t.reserved0, 0);
        assert!(t.submit_batch.is_some());
        for (major, minor) in [(2, 0), (0, 0), (1, 1)] {
            let (s, t) = ask(major, minor, full);
            assert_eq!(s, NVSTX_E_ABI_MISMATCH, "{major}.{minor}");
            assert_eq!(t.reserved0, 0, "{major}.{minor}: the table is zeroed");
            assert!(t.submit_batch.is_none() && t.family[0] == 0);
        }
        let (s, t) = ask(1, 0, full - 1);
        assert_eq!(s, NVSTX_E_INVALID_ARGUMENT);
        assert_eq!(
            t.reserved0, 0xFFFF_FFFF,
            "a refused size leaves the table untouched"
        );
        // SAFETY: ownership: no table is passed. bounds: `out` is null, which query refuses before any write.
        // aliasing: none. lifetime: nothing outlives the call.
        let s = unsafe { query::<Probe>(1, 0, std::ptr::null_mut(), full) };
        assert_eq!(s, NVSTX_E_INVALID_ARGUMENT);
    }

    /// `nv-stx.ec.v1` (S4.12): the request's bytes are the header's layout, field by field at the golden offsets
    /// (ALLOW: they decode back to the same request); DENY: a wrong size, `struct_size`, `struct_version`, an unknown
    /// required flag or a non-zero reserved byte is refused, never stripped.
    #[test]
    fn ec_request_bytes_follow_the_header_and_refuse_a_foreign_request() {
        use abi::{EC_OP_RECONSTRUCT, EC_REQ_SIZE, EcReqV1};
        let mut r = EcReqV1::new(EC_OP_RECONSTRUCT);
        r.coding_scheme = 0x8001;
        r.coding_matrix_version = 1;
        r.k = 4;
        r.m = 2;
        r.present = 0b11_1110;
        r.fragment_len = 0x0102_0304_0506;
        let b = r.to_bytes();
        assert_eq!(&b[0..4], &EC_REQ_SIZE.to_le_bytes());
        assert_eq!(&b[16..20], &EC_OP_RECONSTRUCT.to_le_bytes());
        assert_eq!(&b[20..22], &[0x01, 0x80]);
        assert_eq!((b[24], b[25]), (4, 2));
        assert_eq!(&b[32..40], &0b11_1110u64.to_le_bytes());
        assert_eq!(&b[40..48], &0x0102_0304_0506u64.to_le_bytes());
        assert_eq!(EcReqV1::from_bytes(&b), Some(r));
        assert_eq!(EcReqV1::from_bytes(&b[..47]), None, "short");
        let mut long = b.to_vec();
        long.push(0);
        assert_eq!(EcReqV1::from_bytes(&long), None, "long");
        for (at, why) in [
            (0, "struct_size"),
            (4, "struct_version"),
            (15, "an unknown required flag"),
            (29, "a reserved byte"),
        ] {
            let mut x = b;
            x[at] ^= 0x80;
            assert_eq!(EcReqV1::from_bytes(&x), None, "{why}");
        }
    }
}
