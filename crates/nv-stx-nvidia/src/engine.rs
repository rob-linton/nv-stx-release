//! Engines and tasks (SEAM-10 §3.7-§3.10, §3.14; part B3b, plan R3).
//!
//! SEAM-10 INV-FFI-06/-09: every accepted task's regions are pinned and their `Arc`s held in the in-flight table until
//!   a `QUIESCED` completion is reaped; a completion without `QUIESCED` (withheld, or synthesized by an unproven
//!   fence) moves them to the context quarantine forever. Cancel, a dropped engine or a fence never release by
//!   themselves: only a reaped `QUIESCED` completion does.
//! SEAM-10 INV-FFI-07: `Completion::Ok` only for status 0, `QUIESCED` and the expected `bytes_out`.
//! SEAM-10 INV-FFI-10: exactly one completion per accepted submit; anything else is `ProtocolViolation`.
//! S0.9 task 3: the cuObject server engine (`EngineKind::CuObjServer`, opened with `Engine::open_cuobj_server`).
//! S0.9 task 5 (CT-FFI-10; SEAM-10 §3.10): memory quarantined without proof of quiescence (a completion without
//!   `QUIESCED`, such as a vendor error while no engine has `fence_proof = "vendor-documented"`, or an unproven
//!   fence) fail-stops the engine: it is fenced with STOP, takes no new work, and its context reports not ready
//!   (`NativeContext::ready`) until the process restarts. Under the context's `FailStopPolicy::ExitProcess` (the
//!   product policy) the trip then ends the process for a supervised restart, and such a context refuses every submit
//!   (`NativeError::DataPathUnbudgeted`) until a quarantine-budget path exists.

use std::cell::Cell;
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::sync::Arc;

use nv_stx_nvidia_sys::bindings_v1::{
    NVSTX_ENDPOINT_IPV4, NVSTX_ENDPOINT_IPV6, nvstx_engine_config_t, nvstx_handle_t, nvstx_hdr_t,
    nvstx_op_params_t, nvstx_op_t, nvstx_params_compress_t, nvstx_params_cuobj_t,
    nvstx_params_ec_t, nvstx_range_t,
};

use crate::context::NativeError;
use crate::device::Device;
use crate::ffi;
use crate::lifecycle::{
    InFlight, InFlightTable, LifecycleError, Outcome, ReapAction, fail_stops, reap_action,
};
use crate::region::{OwnerTag, RangeRef, RegionInner};
use crate::status::ShimStatus;

/// Engine kinds this build implements (SEAM-10 §3.7 numbering).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngineKind {
    Ec = 1,
    Decompress = 2,
    Dma = 4,
    /// S0.9 task 3: the cuObject server (`CUOBJ_PULL`, `CUOBJ_PUSH`); open it with [`Engine::open_cuobj_server`].
    CuObjServer = 7,
}

/// SEAM-10 INV-FFI-20: the cuObject server's per-call limits (vendor-pins.toml `CUOBJ_SERVER`, documented for server
/// 2.0.0; qualify-in-M0 for 2.0.0.109). A larger task is refused, never split; segmentation lives above the shim.
pub const CUOBJ_MAX_TASK_BYTES: u64 = 1 << 30;
/// The most local ranges (scatter-gather entries) one cuObject task takes.
pub const CUOBJ_MAX_SGE: usize = 10;
/// The shim's cap on a token's length (SEAM-10 §3.7 rule 8; no vendor discovery call).
pub const CUOBJ_MAX_TOKEN_LEN: usize = 4096;
/// The shim ABI minor that carries the cuObject endpoint in `nvstx_engine_config_t` (ABI 1.1).
pub const CUOBJ_ABI_MINOR: u16 = 1;

/// The P-5 cuObject RDMA descriptor's length (WP-M0-09 vendor facts P-5).
const DESCRIPTOR_LEN: usize = 81;

fn hex_field(s: &[u8]) -> Option<u64> {
    if s.is_empty() || s.len() > 16 {
        return None;
    }
    s.iter().try_fold(0u64, |v, &c| {
        let d = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => return None,
        };
        Some((v << 4) | u64::from(d))
    })
}

/// A client's cuObject RDMA descriptor (the `x-amz-rdma-token` bytes): a bearer capability naming the client's
/// registered region. Visible only to CP-015 (SEAM-10 INV-FFI-15: only native providers depend on this crate); never
/// logged ([`std::fmt::Debug`] shows its region size only).
///
/// Built only from a P-5 descriptor (81 ASCII characters: 16 hex base address, 8 hex region size, 8 hex rkey, 4 hex
/// LID, 6 hex DCT number, a `0`/`1` GID flag and 32 hex GID, colon-separated), with the same strictness as the shim:
/// SEAM-10 §3.7 rule 8 needs the descriptor's range to check the window, so an opaque token is refused (fail closed).
#[derive(Clone, PartialEq, Eq)]
pub struct CuObjToken {
    bytes: Vec<u8>,
    region_size: u32,
}

impl std::fmt::Debug for CuObjToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CuObjToken")
            .field("region_size", &self.region_size)
            .finish_non_exhaustive()
    }
}

impl CuObjToken {
    /// Parses `bytes` as a P-5 descriptor. Refused: an empty or over-long token (`CUOBJ_MAX_TOKEN_LEN`), another
    /// length or field width, a non-hex digit, a flag other than `0`/`1`, a zero size, rkey or DCT number, a GID flag
    /// of `0` with a non-zero GID, and a region whose end overflows 64 bits.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self, NativeError> {
        let bytes = bytes.into();
        if bytes.is_empty() {
            return Err(NativeError::InvalidOp("missing token"));
        }
        if bytes.len() > CUOBJ_MAX_TOKEN_LEN {
            return Err(NativeError::LimitExceeded(
                "token longer than max_token_len",
            ));
        }
        let region_size = parse_descriptor(&bytes).ok_or(NativeError::InvalidOp(
            "token is not a cuObject RDMA descriptor",
        ))?;
        Ok(Self { bytes, region_size })
    }

    /// The size of the client region the descriptor names.
    pub fn region_size(&self) -> u32 {
        self.region_size
    }
}

/// The P-5 parse; returns the region size. Mirrors `native/nvidia-shim/src/cuobj.cpp` `parse_descriptor`.
fn parse_descriptor(text: &[u8]) -> Option<u32> {
    if text.len() != DESCRIPTOR_LEN {
        return None;
    }
    let fields: Vec<&[u8]> = text.split(|&c| c == b':').collect();
    let widths = [16, 8, 8, 4, 6, 1, 32];
    if fields.len() != widths.len() || fields.iter().zip(widths).any(|(f, w)| f.len() != w) {
        return None;
    }
    let addr = hex_field(fields[0])?;
    let size = u32::try_from(hex_field(fields[1])?).ok()?;
    let rkey = hex_field(fields[2])?;
    hex_field(fields[3])?;
    let dctn = hex_field(fields[4])?;
    let present = match fields[5] {
        b"0" => false,
        b"1" => true,
        _ => return None,
    };
    let mut gid_zero = true;
    for pair in fields[6].chunks(2) {
        gid_zero &= hex_field(pair)? == 0;
    }
    if size == 0 || rkey == 0 || dctn == 0 || (!present && !gid_zero) {
        return None;
    }
    addr.checked_add(u64::from(size))?;
    Some(size)
}

/// SEAM-10 §3.7 rule 8 and INV-FFI-20, checked in Rust before the shim checks them again: 1..=`CUOBJ_MAX_SGE` local
/// ranges, `length <= CUOBJ_MAX_TASK_BYTES` (both `LimitExceeded`, never split), the window
/// `[remote_offset, remote_offset + length)` inside the descriptor's region, and `length` equal to the local ranges'
/// total (overflow-checked). Pure, so every rule is unit-tested without a shim.
pub fn check_cuobj(
    token: &CuObjToken,
    remote_offset: u64,
    length: u64,
    local_lens: &[u64],
) -> Result<(), NativeError> {
    if local_lens.is_empty() {
        return Err(NativeError::InvalidOp("missing ranges"));
    }
    if local_lens.len() > CUOBJ_MAX_SGE {
        return Err(NativeError::LimitExceeded("more ranges than max_sge"));
    }
    if length > CUOBJ_MAX_TASK_BYTES {
        return Err(NativeError::LimitExceeded(
            "task larger than max_task_bytes",
        ));
    }
    let inside = remote_offset
        .checked_add(length)
        .is_some_and(|end| end <= u64::from(token.region_size));
    if length == 0 || !inside {
        return Err(NativeError::InvalidOp(
            "window outside the descriptor's region",
        ));
    }
    let total = local_lens
        .iter()
        .try_fold(0u64, |s, &l| s.checked_add(l))
        .ok_or(NativeError::LimitExceeded("local ranges overflow"))?;
    if total != length {
        return Err(NativeError::InvalidOp(
            "length differs from the local ranges' total",
        ));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    Lz4 = 1,
    Deflate = 2,
}

/// The nv-stx EC matrix id of the null profile (`vendor-pins.toml` `[profile.null]`, S15).
pub const EC_MATRIX_CAUCHY_GF256: u32 = 1;

pub enum Op<'r> {
    DmaCopy {
        src: RangeRef<'r>,
        dst: RangeRef<'r>,
    },
    EcEncode {
        k: u16,
        m: u16,
        block_size: u32,
        matrix: u32,
        data: Vec<RangeRef<'r>>,
        parity: Vec<RangeRef<'r>>,
    },
    EcDecode {
        k: u16,
        m: u16,
        block_size: u32,
        matrix: u32,
        present: u64,
        target: u64,
        available: Vec<RangeRef<'r>>,
        out: Vec<RangeRef<'r>>,
    },
    Decompress {
        codec: Codec,
        src: RangeRef<'r>,
        dst: RangeRef<'r>,
        expected_out: u64,
    },
    /// S0.9 task 3, client to server (PUT, upload-part): the vendor reads `length` bytes of the client's window at
    /// `remote_offset` into `local` (handlePutObject, an RDMA READ). At most one outstanding task per token on an
    /// engine: a second is refused by the shim with BUSY (INV-FFI-32).
    CuObjPull {
        token: &'r CuObjToken,
        remote_offset: u64,
        length: u64,
        local: Vec<RangeRef<'r>>,
    },
    /// S0.9 task 3, server to client (GET, range): the vendor writes `local` into the client's window at
    /// `remote_offset` (handleGetObject, an RDMA WRITE).
    CuObjPush {
        token: &'r CuObjToken,
        remote_offset: u64,
        length: u64,
        local: Vec<RangeRef<'r>>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TaskId(pub u64);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Completion {
    Ok {
        task: TaskId,
        correlation: u64,
        bytes_out: u64,
    },
    /// `quiesced == false`: the memory was quarantined (it may still be reachable by the device).
    Failed {
        task: TaskId,
        correlation: u64,
        status: ShimStatus,
        quiesced: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FenceMode {
    Drain = 1,
    Stop = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FenceOutcome {
    Fenced,
    /// No proof the device is done with some task: its completion (synthesized, without `QUIESCED`) quarantines it.
    Unproven,
    /// SEAM-10 0.3 (S26): a DRAIN fence found tasks still in a healthy device. Nothing was synthesized or released;
    /// poll for their completions, then fence again.
    Draining,
}

/// The fence result as the shim reported it (SEAM-10 §3.6 row 25, §3.10). Pure, so every rule is unit-tested.
fn fence_outcome(
    mode: FenceMode,
    r: Result<(), ffi::CallError>,
    outcome: u32,
) -> Result<FenceOutcome, NativeError> {
    match r {
        Ok(()) => Ok(FenceOutcome::Fenced),
        Err(e) if e.status == ShimStatus::FenceUnproven || outcome == 2 => {
            Ok(FenceOutcome::Unproven)
        }
        // SEAM-10 INV-FFI-09: a drain still in progress is not a release and not an error; it never reaches the
        // error-taxonomy mapping (SEAM-20), where BUSY means a destroy-precondition caller bug.
        Err(e) if mode == FenceMode::Drain && e.status == ShimStatus::Busy => {
            Ok(FenceOutcome::Draining)
        }
        Err(e) => Err(NativeError::Call {
            op: "engine_fence",
            error: e,
        }),
    }
}

#[derive(Clone, Copy, Debug)]
pub struct EngineConfig {
    pub max_outstanding: u32,
    pub completion_ring: u32,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            max_outstanding: 64,
            completion_ring: 64,
        }
    }
}

type Holders = Vec<Arc<RegionInner>>;

/// One engine. `Send + !Sync`: submit, poll and fence need `&mut`, so the in-flight table has one owner.
pub struct Engine {
    dev: Arc<Device>,
    handle: nvstx_handle_t,
    kind: EngineKind,
    table: InFlightTable<Holders>,
    /// S0.9 task 5 (CT-FFI-10): this engine fail-stopped (its context's readiness is closed too).
    failed: bool,
    _not_sync: PhantomData<Cell<()>>,
}

fn call(op: &'static str) -> impl FnOnce(ffi::CallError) -> NativeError {
    move |error| NativeError::Call { op, error }
}

struct Built {
    kind: u32,
    src: Vec<nvstx_range_t>,
    dst: Vec<nvstx_range_t>,
    params: nvstx_op_params_t,
    expected: u64,
    holders: Holders,
}

fn holders(r: &[RangeRef<'_>]) -> Holders {
    r.iter().map(|x| x.region.inner.clone()).collect()
}

fn count(n: usize) -> Result<u32, NativeError> {
    u32::try_from(n).map_err(|_| NativeError::InvalidOp("too many ranges"))
}

/// The cuObject ops (S0.9 task 3): local ranges on one side only (the sources of a PUSH, the destinations of a PULL).
/// The token pointer in the returned params borrows `token`, which outlives the submit call that uses it.
fn build_cuobj(kind: EngineKind, op: &Op<'_>) -> Result<Option<Built>, NativeError> {
    let (push, token, remote_offset, length, local) = match op {
        Op::CuObjPull {
            token,
            remote_offset,
            length,
            local,
        } => (false, *token, *remote_offset, *length, local),
        Op::CuObjPush {
            token,
            remote_offset,
            length,
            local,
        } => (true, *token, *remote_offset, *length, local),
        _ => return Ok(None),
    };
    if kind != EngineKind::CuObjServer {
        return Err(NativeError::InvalidOp("op not for this engine kind"));
    }
    let lens: Vec<u64> = local.iter().map(RangeRef::len).collect();
    check_cuobj(token, remote_offset, length, &lens)?;
    let token_len = u32::try_from(token.bytes.len())
        .map_err(|_| NativeError::LimitExceeded("token longer than max_token_len"))?;
    // Zeroed first: the union's bytes past the cuObject block are reserved and must be zero (the shim checks).
    let mut params = nvstx_op_params_t { raw: [0; 192] };
    params.cuobj = nvstx_params_cuobj_t {
        token: token.bytes.as_ptr(),
        token_len,
        reserved: 0,
        remote_offset,
        length,
    };
    let raw: Vec<nvstx_range_t> = local.iter().map(RangeRef::raw).collect();
    let (src, dst) = if push {
        (raw, Vec::new())
    } else {
        (Vec::new(), raw)
    };
    Ok(Some(Built {
        kind: if push { 0x0702 } else { 0x0701 },
        src,
        dst,
        params,
        expected: length,
        holders: holders(local),
    }))
}

fn build(kind: EngineKind, op: &Op<'_>) -> Result<Built, NativeError> {
    if let Some(b) = build_cuobj(kind, op)? {
        return Ok(b);
    }
    let mut params = nvstx_op_params_t { raw: [0; 192] };
    let (want, op_kind, src, dst, expected) = match op {
        Op::DmaCopy { src, dst } => {
            if src.len != dst.len {
                return Err(NativeError::InvalidOp(
                    "source and destination lengths differ",
                ));
            }
            (EngineKind::Dma, 0x0401, vec![*src], vec![*dst], src.len)
        }
        Op::EcEncode {
            k,
            m,
            block_size,
            matrix,
            data,
            parity,
        } => {
            params.ec = nvstx_params_ec_t {
                k: *k,
                m: *m,
                block_size: *block_size,
                matrix_kind: *matrix,
                reserved: 0,
                present_mask: 0,
                target_mask: 0,
            };
            let expected = u64::from(*block_size) * parity.len() as u64;
            (
                EngineKind::Ec,
                0x0101,
                data.clone(),
                parity.clone(),
                expected,
            )
        }
        Op::EcDecode {
            k,
            m,
            block_size,
            matrix,
            present,
            target,
            available,
            out,
        } => {
            params.ec = nvstx_params_ec_t {
                k: *k,
                m: *m,
                block_size: *block_size,
                matrix_kind: *matrix,
                reserved: 0,
                present_mask: *present,
                target_mask: *target,
            };
            let expected = u64::from(*block_size) * out.len() as u64;
            (
                EngineKind::Ec,
                0x0102,
                available.clone(),
                out.clone(),
                expected,
            )
        }
        Op::Decompress {
            codec,
            src,
            dst,
            expected_out,
        } => {
            params.compress = nvstx_params_compress_t {
                codec: *codec as u32,
                reserved: 0,
                expected_out: *expected_out,
            };
            (
                EngineKind::Decompress,
                0x0201,
                vec![*src],
                vec![*dst],
                *expected_out,
            )
        }
        Op::CuObjPull { .. } | Op::CuObjPush { .. } => {
            return Err(NativeError::InvalidOp(
                "cuObject op not built by build_cuobj",
            ));
        }
    };
    if want != kind {
        return Err(NativeError::InvalidOp("op not for this engine kind"));
    }
    if src.is_empty() || dst.is_empty() {
        return Err(NativeError::InvalidOp("missing ranges"));
    }
    count(src.len())?;
    count(dst.len())?;
    let mut h = holders(&src);
    h.extend(holders(&dst));
    Ok(Built {
        kind: op_kind,
        src: src.iter().map(RangeRef::raw).collect(),
        dst: dst.iter().map(RangeRef::raw).collect(),
        params,
        expected,
        holders: h,
    })
}

impl Engine {
    pub fn open(
        dev: &Arc<Device>,
        kind: EngineKind,
        cfg: EngineConfig,
    ) -> Result<Self, NativeError> {
        if kind == EngineKind::CuObjServer {
            return Err(NativeError::InvalidOp(
                "CUOBJ_SERVER needs an endpoint: Engine::open_cuobj_server",
            ));
        }
        Self::open_with(dev, kind, cfg, None)
    }

    /// S0.9 task 3: opens the cuObject server engine bound to `endpoint` (the IP address and port of the RDMA
    /// interface its cuObjServer serves; ABI 1.1). Refused in Rust, as in the shim: a port of 0, the unspecified
    /// address, or a shim older than ABI 1.1 (which has no endpoint field).
    pub fn open_cuobj_server(
        dev: &Arc<Device>,
        cfg: EngineConfig,
        endpoint: SocketAddr,
    ) -> Result<Self, NativeError> {
        if endpoint.port() == 0 || endpoint.ip().is_unspecified() {
            return Err(NativeError::InvalidOp(
                "cuObject endpoint needs an address and a port",
            ));
        }
        if dev.ctx.lib.build_info().abi_minor < CUOBJ_ABI_MINOR {
            return Err(NativeError::InvalidOp(
                "the shim predates ABI 1.1: no cuObject endpoint",
            ));
        }
        Self::open_with(dev, EngineKind::CuObjServer, cfg, Some(endpoint))
    }

    fn open_with(
        dev: &Arc<Device>,
        kind: EngineKind,
        cfg: EngineConfig,
        endpoint: Option<SocketAddr>,
    ) -> Result<Self, NativeError> {
        let (family, port, addr) = match endpoint {
            None => (0, 0, [0u8; 16]),
            Some(SocketAddr::V4(a)) => {
                let mut b = [0u8; 16];
                b[..4].copy_from_slice(&a.ip().octets());
                (NVSTX_ENDPOINT_IPV4 as u16, a.port(), b)
            }
            Some(SocketAddr::V6(a)) => (NVSTX_ENDPOINT_IPV6 as u16, a.port(), a.ip().octets()),
        };
        let c = nvstx_engine_config_t {
            hdr: nvstx_hdr_t {
                struct_size: core::mem::size_of::<nvstx_engine_config_t>() as u32,
                struct_version: 1,
                required_flags: 0,
            },
            max_outstanding: cfg.max_outstanding,
            completion_ring: cfg.completion_ring,
            backend_id: 0,
            flags: 0,
            endpoint_family: family,
            endpoint_port: port,
            reserved1: 0,
            endpoint_addr: addr,
        };
        let handle = ffi::engine_open(dev.ctx.table(), dev.handle, kind as u32, &c)
            .map_err(call("engine_open"))?;
        Ok(Self {
            dev: dev.clone(),
            handle,
            kind,
            table: InFlightTable::default(),
            failed: false,
            _not_sync: PhantomData,
        })
    }

    pub fn kind(&self) -> EngineKind {
        self.kind
    }

    /// Accepted tasks not yet reaped.
    pub fn in_flight(&self) -> usize {
        self.table.len()
    }

    pub fn submit(
        &mut self,
        owner: OwnerTag,
        correlation: u64,
        op: Op<'_>,
    ) -> Result<TaskId, NativeError> {
        // SEAM-10 INV-FFI-08: a fail-stopped engine or context accepts no new work; nothing reaches the shim.
        if !self.dev.ctx.fail_stop.admits(self.failed) {
            return Err(NativeError::FailStopped);
        }
        // SEAM-10 INV-FFI-08: a context whose fail-stop ends the process runs no data path until the quarantine-budget
        // path exists, so no client-controlled input (rkey, offset, length) can end storage; the first PR that wires a
        // product data path through Engine must bring the budget path with it. Nothing reaches the shim.
        if !self.dev.ctx.on_fail_stop.admits_data_path() {
            return Err(NativeError::DataPathUnbudgeted);
        }
        let b = build(self.kind, &op)?;
        let raw = nvstx_op_t {
            hdr: nvstx_hdr_t {
                struct_size: core::mem::size_of::<nvstx_op_t>() as u32,
                struct_version: 1,
                required_flags: 0,
            },
            op_kind: b.kind,
            op_flags: 0,
            correlation_id: correlation,
            owner_tag: owner.0,
            key: nvstx_handle_t { raw: 0 },
            peer: nvstx_handle_t { raw: 0 },
            src: b.src.as_ptr(),
            dst: b.dst.as_ptr(),
            n_src: count(b.src.len())?,
            n_dst: count(b.dst.len())?,
            params: b.params,
        };
        let task = ffi::submit(self.dev.ctx.table(), self.handle, &raw).map_err(call("submit"))?;
        // Accepted: pin every range's region before anything can reap it (poll needs &mut self).
        for r in &b.holders {
            r.pins.pin();
        }
        let f = InFlight {
            holders: b.holders,
            expected: b.expected,
            correlation,
        };
        if let Err(e) = self.table.insert(task.raw, f) {
            // The shim reused a live task handle. Its regions stay pinned: nothing is released on a violation.
            tracing::error!(?e, "nvidia shim returned a task handle already in flight");
            return Err(NativeError::ProtocolViolation(e));
        }
        Ok(TaskId(task.raw))
    }

    /// Reaps one completion: the completion, and whether it fail-stops this engine.
    fn reap(
        &mut self,
        c: &nv_stx_nvidia_sys::bindings_v1::nvstx_completion_t,
    ) -> Result<(Completion, bool), LifecycleError> {
        let (f, outcome) = self
            .table
            .complete(c.task.raw, c.status, c.flags, c.bytes_out)?;
        let task = TaskId(c.task.raw);
        let action = reap_action(outcome);
        match action {
            ReapAction::Release => {
                let mut err = None;
                for r in &f.holders {
                    if let Err(e) = r.pins.unpin() {
                        err = Some(e);
                    }
                }
                drop(f.holders);
                if let Some(e) = err {
                    return Err(e);
                }
            }
            ReapAction::Quarantine => {
                let bytes: u64 = f.holders.iter().map(|r| r.len()).sum();
                tracing::warn!(
                    task = task.0,
                    bytes,
                    "completion without QUIESCED: task memory quarantined"
                );
                self.dev.ctx.quarantine.hold(Box::new(f.holders), bytes);
            }
        }
        let done = match outcome {
            Outcome::Success { bytes_out } => Completion::Ok {
                task,
                correlation: f.correlation,
                bytes_out,
            },
            Outcome::Failed { status, quiesced } => Completion::Failed {
                task,
                correlation: f.correlation,
                status: ShimStatus::from_raw(status),
                quiesced,
            },
        };
        Ok((done, fail_stops(action)))
    }

    /// Fail-stops this engine and closes its context's readiness (S0.9 task 5, CT-FFI-10). `stop`: also fence the
    /// engine with STOP (a fatal completion); false when the caller's own fence already completed every task.
    fn fail_stop(&mut self, stop: bool, why: &'static str) {
        // SEAM-10 INV-FFI-08: memory quarantined without quiescence proof: the engine takes no new work, readiness
        // closes for the process, and the engine is fenced (STOP) so nothing queued reaches the device. What STOP
        // synthesizes for tasks still in the device arrives through `poll` and is quarantined like this one.
        // Readiness closes first (every engine refuses from here); the policy runs after the STOP fence, so an
        // exiting process has stopped this engine's queue before it goes.
        let tripped = self.dev.ctx.fail_stop.trip();
        if !self.failed {
            self.failed = true;
            if stop {
                let (r, res) =
                    ffi::engine_fence(self.dev.ctx.table(), self.handle, FenceMode::Stop as u32);
                let outcome = fence_outcome(FenceMode::Stop, r, res.outcome);
                tracing::warn!(
                    reason = why,
                    ?outcome,
                    synthesized = res.tasks_synthesized,
                    "nvidia engine fail-stopped and fenced (STOP)"
                );
            }
        }
        if tripped {
            self.dev.ctx.fail_stopped(why, self.kind);
        }
    }

    /// Reaps up to `max` completions into `out`; returns how many. A completion the table does not know is a
    /// `ProtocolViolation` (reported after the others are processed).
    pub fn poll(&mut self, out: &mut Vec<Completion>, max: usize) -> Result<usize, NativeError> {
        let cap = u32::try_from(max.min(1024)).unwrap_or(1024);
        let raw = ffi::poll(self.dev.ctx.table(), self.handle, cap).map_err(call("poll"))?;
        let mut violation = None;
        let mut n = 0;
        let mut unproven = false;
        for c in &raw {
            match self.reap(c) {
                Ok((done, stops)) => {
                    unproven |= stops;
                    out.push(done);
                    n += 1;
                }
                Err(e) => violation = Some(e),
            }
        }
        if unproven {
            self.fail_stop(true, "completion without QUIESCED");
        }
        match violation {
            Some(e) => Err(NativeError::ProtocolViolation(e)),
            None => Ok(n),
        }
    }

    /// Requests cancellation; the task's one completion still arrives through `poll`.
    pub fn cancel(&mut self, task: TaskId) -> Result<(), NativeError> {
        ffi::cancel(self.dev.ctx.table(), nvstx_handle_t { raw: task.0 }).map_err(call("cancel"))
    }

    pub fn fence(&mut self, mode: FenceMode) -> Result<FenceOutcome, NativeError> {
        let (r, res) = ffi::engine_fence(self.dev.ctx.table(), self.handle, mode as u32);
        let outcome = fence_outcome(mode, r, res.outcome);
        if matches!(outcome, Ok(FenceOutcome::Unproven)) {
            // SEAM-10 INV-FFI-08: a fence without proof fail-stops (the fence itself completed every task).
            self.fail_stop(false, "fence without proof of quiescence");
        }
        outcome
    }
}

// Compile-time checks of the threading contract (SEAM-10 §3.14, §3.17): an Engine moves between threads but is not
// shared; regions, devices and the context are shareable.
const _: () = {
    const fn send<T: Send>() {}
    const fn send_sync<T: Send + Sync>() {}
    send::<Engine>();
    send_sync::<crate::Region>();
    send_sync::<Device>();
    send_sync::<crate::NativeContext>();
};

impl Drop for Engine {
    fn drop(&mut self) {
        // Drain and reap what the device has finished; never release anything without a QUIESCED reap.
        let _ = self.fence(FenceMode::Drain);
        let mut sink = Vec::new();
        for _ in 0..64 {
            match self.poll(&mut sink, 1024) {
                Ok(0) | Err(_) => break,
                Ok(_) => sink.clear(),
            }
        }
        let left = self.table.drain();
        if !left.is_empty() {
            let bytes: u64 = left
                .iter()
                .flat_map(|f| f.holders.iter())
                .map(|r| r.len())
                .sum();
            tracing::warn!(
                tasks = left.len(),
                bytes,
                "engine dropped with tasks outstanding: memory quarantined"
            );
            let holders: Vec<Holders> = left.into_iter().map(|f| f.holders).collect();
            self.dev.ctx.quarantine.hold(Box::new(holders), bytes);
            // SEAM-10 INV-FFI-08: memory quarantined without quiescence proof closes the context's readiness.
            self.dev
                .ctx
                .trip_fail_stop("engine dropped with tasks outstanding", self.kind);
        }
        if let Err(e) = ffi::engine_close(self.dev.ctx.table(), self.handle) {
            tracing::warn!(status = ?e.status, message_id = e.message_id, "engine_close refused; engine left open");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::Write as _;
    use std::sync::PoisonError;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use nv_stx_nvidia_sys::ShimHandle;

    use crate::admit::{NodeMode, SignatureState};
    use crate::context::{ContextConfig, NativeContext, ShimLibrary};
    use crate::ffi::{OwnedBuffer, RegistrableMemory, mock};
    use crate::lifecycle::{FAIL_STOP_EXIT_STATUS, FailStopPolicy};
    use crate::region::{Access, Region};

    /// Counts ERROR events; with `stderr`, also writes each one's fields as one line to stderr, the product sink (the
    /// child's report to its parent, since the child cannot return).
    struct ErrorLines {
        errors: Arc<AtomicUsize>,
        stderr: bool,
    }

    struct Fields(String);

    impl tracing::field::Visit for Fields {
        fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
            use std::fmt::Write as _;
            let _ = write!(self.0, "{}={:?} ", f.name(), v);
        }
    }

    impl tracing::Subscriber for ErrorLines {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, e: &tracing::Event<'_>) {
            if *e.metadata().level() != tracing::Level::ERROR {
                return;
            }
            self.errors.fetch_add(1, Ordering::SeqCst);
            if self.stderr {
                let mut f = Fields(String::new());
                e.record(&mut f);
                f.0.push('\n');
                let _ = std::io::stderr().write_all(f.0.as_bytes());
            }
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// Runs `f` with `sub` as this thread's subscriber, after pinning a second dispatcher for the whole process. While
    /// only one dispatcher was ever registered, tracing-core sets a callsite's interest from the default of whichever
    /// thread first hits it: a parallel test with no subscriber that trips first would cache `Interest::never` for
    /// the audit line and `sub` would count 0. With two registered, every live dispatcher is asked.
    fn with_errors<T>(sub: ErrorLines, f: impl FnOnce() -> T) -> T {
        static PIN: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
        PIN.get_or_init(|| tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default()));
        tracing::subscriber::with_default(sub, f)
    }

    /// A context over the mock's engine half, with `policy`.
    fn context(policy: FailStopPolicy) -> NativeContext {
        let lib = ShimLibrary::from_handle(
            ShimHandle::from_table(mock::table_engines()),
            SignatureState::UnsignedDevelopment,
            &[7; 32],
            NodeMode::Development,
        )
        .expect("mock library");
        NativeContext::create(
            lib,
            ContextConfig {
                development_mode: true,
                on_fail_stop: policy,
                ..ContextConfig::default()
            },
        )
        .expect("context")
    }

    /// Two registered 4 KiB regions on `dev`.
    fn regions(dev: &Arc<Device>) -> (Region, Region) {
        let reg = || {
            let mem: Arc<dyn RegistrableMemory> = Arc::new(OwnedBuffer::new(4096).expect("buf"));
            Region::register(dev, mem, Access::LOCAL_RW, OwnerTag(9)).expect("region")
        };
        (reg(), reg())
    }

    /// A DMA copy of `MOCK_TASK_BYTES` from `a` to `b`.
    fn copy<'r>(a: &'r Region, b: &'r Region) -> Op<'r> {
        Op::DmaCopy {
            src: a.range(0, mock::MOCK_TASK_BYTES).expect("src"),
            dst: b.range(0, mock::MOCK_TASK_BYTES).expect("dst"),
        }
    }

    /// Whether engine `e` ever handed a task to the shim.
    fn sent(e: &Engine) -> bool {
        mock::SENT_BY
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&e.handle.raw)
    }

    const CHILD_ENV: &str = "NVSTX_TEST_FAIL_STOP_CHILD";
    const CHILD_TEST: &str = "engine::tests::ct_ffi_10_exit_process_ends_the_process_with_its_status_and_a_fresh_one_works";

    /// CT-FFI-10 / S0.9 task 5, the product policy end to end over the mock shim, in two processes:
    /// - the child (this test re-run with `CHILD_ENV`): a context with `ExitProcess(FAIL_STOP_EXIT_STATUS)` is ready;
    ///   its submit is refused with `DataPathUnbudgeted` and reaches nothing (DENY); an unproven STOP fence trips the
    ///   latch, which writes one audit line and ends the process with exactly the status;
    /// - the parent: reads that status and the one line, then a fresh context in this other process is ready, discovers,
    ///   and (Latch, the harness policy) submits and reaps a task (ALLOW).
    #[test]
    fn ct_ffi_10_exit_process_ends_the_process_with_its_status_and_a_fresh_one_works() {
        if std::env::var_os(CHILD_ENV).is_some() {
            let errors = Arc::new(AtomicUsize::new(0));
            let sub = ErrorLines {
                errors,
                stderr: true,
            };
            with_errors(sub, || {
                let ctx = context(FailStopPolicy::ExitProcess(FAIL_STOP_EXIT_STATUS));
                assert!(ctx.ready());
                let dev = ctx.open_device("mock0").expect("device");
                let mut e =
                    Engine::open(&dev, EngineKind::Dma, EngineConfig::default()).expect("engine");
                let (a, b) = regions(&dev);
                assert_eq!(
                    e.submit(OwnerTag(9), 1, copy(&a, &b)).err(),
                    Some(NativeError::DataPathUnbudgeted)
                );
                assert!(!sent(&e), "a refused submit reaches nothing");
                assert!(ctx.ready(), "a refusal is not a fail-stop");
                // The trip: never returns under ExitProcess.
                let _ = e.fence(FenceMode::Stop);
                panic!("ExitProcess returned from the fail-stop");
            });
            return;
        }
        let exe = std::env::current_exe().expect("test binary");
        let out = std::process::Command::new(exe)
            .args([CHILD_TEST, "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD_ENV, "1")
            .output()
            .expect("run the child");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(i32::from(FAIL_STOP_EXIT_STATUS)),
            "child: {:?}\nstderr:\n{stderr}",
            out.status
        );
        let audit: Vec<&str> = stderr
            .lines()
            .filter(|l| l.contains("fail-stopped"))
            .collect();
        assert_eq!(audit.len(), 1, "exactly one audit line:\n{stderr}");
        for field in [
            "reason=\"fence without proof of quiescence\"",
            "quarantined_bytes=0",
            "engine_kind=Dma",
            "action=\"exit_process\"",
            &format!("exit_status={FAIL_STOP_EXIT_STATUS}"),
        ] {
            assert!(audit[0].contains(field), "{field} in {}", audit[0]);
        }

        // A fresh process (this one): the restarted product context is ready and discovers ...
        let product = context(FailStopPolicy::default());
        assert!(product.ready());
        assert_eq!(product.discover(&["mock0"]).expect("discover").len(), 1);
        // ... and a fresh context submits and reaps successfully (Latch: the policy that admits a data path today).
        let ctx = context(FailStopPolicy::Latch);
        let dev = ctx.open_device("mock0").expect("device");
        let mut e = Engine::open(&dev, EngineKind::Dma, EngineConfig::default()).expect("engine");
        let (a, b) = regions(&dev);
        let t = e.submit(OwnerTag(9), 7, copy(&a, &b)).expect("submit");
        assert!(sent(&e));
        let mut done = Vec::new();
        assert_eq!(e.poll(&mut done, 4).expect("poll"), 1);
        assert_eq!(
            done,
            [Completion::Ok {
                task: t,
                correlation: 7,
                bytes_out: mock::MOCK_TASK_BYTES
            }]
        );
        assert!(ctx.ready());
    }

    fn trip_latch() -> NativeContext {
        let ctx = context(FailStopPolicy::Latch);
        let dev = ctx.open_device("mock0").expect("device");
        let mut e = Engine::open(&dev, EngineKind::Dma, EngineConfig::default()).expect("engine");
        let (a, b) = regions(&dev);
        e.submit(OwnerTag(9), 1, copy(&a, &b)).expect("submit");
        let mut done = Vec::new();
        assert_eq!(e.poll(&mut done, 4).expect("poll"), 1);
        assert_eq!(
            e.fence(FenceMode::Stop).expect("fence"),
            FenceOutcome::Unproven
        );
        assert!(!ctx.ready());
        drop((e, a, b));
        ctx
    }

    /// The harness race behind the arm64 red of 20 November: another thread, with no subscriber, is the first to hit the
    /// audit callsite while this thread's subscriber is in place. Without [`with_errors`]'s pinned dispatcher the
    /// callsite caches `Interest::never` and this thread counts 0 lines.
    #[test]
    fn ct_ffi_10_audit_line_reaches_the_test_subscriber_when_another_thread_trips_first() {
        let errors = Arc::new(AtomicUsize::new(0));
        let sub = ErrorLines {
            errors: errors.clone(),
            stderr: false,
        };
        with_errors(sub, || {
            std::thread::spawn(|| drop(trip_latch()))
                .join()
                .expect("other thread");
            let _ctx = trip_latch();
            assert_eq!(errors.load(Ordering::SeqCst), 1, "one audit line");
        });
    }

    /// S0.9 task 5: the Latch policy never exits. A successful call through the engine first (ALLOW), then an unproven
    /// STOP trips the latch: the process carries on, exactly one audit line is written, readiness is closed and every
    /// submit is refused with `FailStopped` (DENY); a second unproven fence writes no second line.
    #[test]
    fn ct_ffi_10_latch_policy_never_exits() {
        let errors = Arc::new(AtomicUsize::new(0));
        let sub = ErrorLines {
            errors: errors.clone(),
            stderr: false,
        };
        with_errors(sub, || {
            let ctx = context(FailStopPolicy::Latch);
            let dev = ctx.open_device("mock0").expect("device");
            let mut e =
                Engine::open(&dev, EngineKind::Dma, EngineConfig::default()).expect("engine");
            let (a, b) = regions(&dev);
            e.submit(OwnerTag(9), 1, copy(&a, &b)).expect("submit");
            let mut done = Vec::new();
            assert_eq!(e.poll(&mut done, 4).expect("poll"), 1);
            assert_eq!(
                e.fence(FenceMode::Stop).expect("fence"),
                FenceOutcome::Unproven
            );
            // Still running: Latch did not exit.
            assert!(!ctx.ready());
            assert_eq!(errors.load(Ordering::SeqCst), 1, "one audit line");
            assert_eq!(
                e.submit(OwnerTag(9), 2, copy(&a, &b)).err(),
                Some(NativeError::FailStopped)
            );
            let mut e2 =
                Engine::open(&dev, EngineKind::Dma, EngineConfig::default()).expect("engine 2");
            assert_eq!(
                e2.submit(OwnerTag(9), 3, copy(&a, &b)).err(),
                Some(NativeError::FailStopped)
            );
            assert!(!sent(&e2));
            let _ = e2.fence(FenceMode::Stop);
            assert_eq!(errors.load(Ordering::SeqCst), 1, "the latch logs once");
        });
    }

    /// S0.9 task 5 (XO, review MED-2): a product-policy context takes no data-path work until a quarantine budget
    /// exists. DENY: its submit is refused with `DataPathUnbudgeted`, nothing reaches the shim, nothing trips, the
    /// process carries on; ALLOW: a Latch context on the same shim submits.
    #[test]
    fn ct_ffi_10_product_policy_refuses_submit_without_a_budget() {
        let ctx = context(FailStopPolicy::ExitProcess(FAIL_STOP_EXIT_STATUS));
        let dev = ctx.open_device("mock0").expect("device");
        let mut e = Engine::open(&dev, EngineKind::Dma, EngineConfig::default()).expect("engine");
        let (a, b) = regions(&dev);
        for c in 0..3 {
            assert_eq!(
                e.submit(OwnerTag(9), c, copy(&a, &b)).err(),
                Some(NativeError::DataPathUnbudgeted)
            );
        }
        assert!(!sent(&e));
        assert_eq!(e.in_flight(), 0);
        assert!(ctx.ready());
        drop((e, a, b));

        let latch = context(FailStopPolicy::Latch);
        let dev = latch.open_device("mock0").expect("device");
        let mut e = Engine::open(&dev, EngineKind::Dma, EngineConfig::default()).expect("engine");
        let (a, b) = regions(&dev);
        e.submit(OwnerTag(9), 1, copy(&a, &b)).expect("submit");
        assert!(sent(&e));
        let mut done = Vec::new();
        assert_eq!(e.poll(&mut done, 4).expect("poll"), 1);
    }

    fn err(status: ShimStatus) -> Result<(), ffi::CallError> {
        Err(ffi::CallError {
            status,
            message_id: 0,
            vendor_component: 0,
            message: String::new(),
        })
    }

    /// A P-5 descriptor: base address, region size, rkey, LID 0, DCT number, GID flag and GID.
    fn p5(addr: u64, size: u32, rkey: u32, dctn: u32, flag: char, gid: &str) -> String {
        format!("{addr:016x}:{size:08x}:{rkey:08x}:0000:{dctn:06x}:{flag}:{gid}")
    }
    const NO_GID: &str = "00000000000000000000000000000000";

    fn token(size: u32) -> CuObjToken {
        CuObjToken::new(p5(0x7f00_0000_0000, size, 0xabcd, 0xc0de, '0', NO_GID)).expect("valid P-5")
    }

    // S0.9 task 3: the token is a P-5 descriptor, parsed with the shim's strictness (src/cuobj.cpp), and never shown.
    #[test]
    fn cuobj_token_is_a_p5_descriptor() {
        // Positives: lower case, upper case with a GID (RoCE).
        let t = token(8192);
        assert_eq!(t.region_size(), 8192);
        let roce = p5(
            0xABCD_EF00_0000,
            0x1000,
            0xBEEF,
            0x1234,
            '1',
            "FE800000000000000000000000000001",
        );
        assert!(CuObjToken::new(roce.to_uppercase()).is_ok());
        // The bearer bytes never reach Debug output.
        let shown = format!("{t:?}");
        assert!(shown.contains("8192") && !shown.contains("abcd") && !shown.contains("7f00"));
        // Refusals: empty, over-long (a limit), other lengths and widths, non-hex, flag, zero fields, stray GID,
        // overflowing region.
        assert_eq!(
            CuObjToken::new(Vec::new()),
            Err(NativeError::InvalidOp("missing token"))
        );
        assert!(matches!(
            CuObjToken::new(vec![b'a'; CUOBJ_MAX_TOKEN_LEN + 1]),
            Err(NativeError::LimitExceeded(_))
        ));
        let good = p5(0x1000, 4096, 1, 1, '0', NO_GID);
        let refused = |s: &str| matches!(CuObjToken::new(s), Err(NativeError::InvalidOp(_)));
        assert!(!refused(&good)); // the paired positive of every mutation below
        assert!(refused(&good[..80]));
        assert!(refused(&format!("{good}0")));
        assert!(refused(&good.replacen(':', "-", 1)));
        assert!(refused(&good.replacen('0', "g", 1)));
        assert!(refused(&p5(0x1000, 4096, 1, 1, '2', NO_GID)));
        assert!(refused(&p5(0x1000, 0, 1, 1, '0', NO_GID)));
        assert!(refused(&p5(0x1000, 4096, 0, 1, '0', NO_GID)));
        assert!(refused(&p5(0x1000, 4096, 1, 0, '0', NO_GID)));
        assert!(refused(&p5(
            0x1000,
            4096,
            1,
            1,
            '0',
            "000000000000000000000000000000ff"
        )));
        assert!(refused(&p5(u64::MAX - 0xfff, 0x2000, 1, 1, '0', NO_GID)));
        assert!(refused(&"a".repeat(80)));
    }

    // CT-FFI-21 (Rust half, SIMULATED-free: pure): 1 GiB - 1 over 10 ranges passes; 1 GiB + 1 and 11 ranges are
    // LIMIT_EXCEEDED in Rust before any native call (INV-FFI-20: refused, never split). The shim half is
    // native/nvidia-shim/tests/backend_tests.cpp test_cuobj_limits_and_token.
    #[test]
    fn ct_ffi_21_cuobj_limits_rust_half() {
        let t = token(0x5000_0000);
        let gib = CUOBJ_MAX_TASK_BYTES;
        let part = (gib - 1) / 10;
        let mut ten = vec![part; 9];
        ten.push(gib - 1 - 9 * part);
        assert_eq!(check_cuobj(&t, 0, gib - 1, &ten), Ok(()));
        *ten.last_mut().expect("ten") += 1;
        assert_eq!(check_cuobj(&t, 0, gib, &ten), Ok(())); // the limit is inclusive
        *ten.last_mut().expect("ten") += 1;
        assert!(matches!(
            check_cuobj(&t, 0, gib + 1, &ten),
            Err(NativeError::LimitExceeded(_))
        ));
        let eleven = vec![4096u64; 11];
        assert!(matches!(
            check_cuobj(&t, 0, 11 * 4096, &eleven),
            Err(NativeError::LimitExceeded(_))
        ));
        assert_eq!(check_cuobj(&t, 0, 10 * 4096, &eleven[..10]), Ok(()));
        // Rule 8: the window lies inside the descriptor's region, overflow-checked; length equals the local total.
        let small = token(8192);
        assert_eq!(check_cuobj(&small, 4096, 4096, &[4096]), Ok(()));
        for (off, len, lens) in [
            (4097u64, 4096u64, vec![4096u64]),
            (u64::MAX, 4096, vec![4096]),
            (0, 0, vec![1]),
            (0, 4095, vec![4096]),
            (0, 4096, vec![]),
        ] {
            assert!(
                matches!(
                    check_cuobj(&small, off, len, &lens),
                    Err(NativeError::InvalidOp(_))
                ),
                "{off} {len} {lens:?}"
            );
        }
        assert!(matches!(
            check_cuobj(&t, 0, 4096, &[u64::MAX, 2]),
            Err(NativeError::LimitExceeded(_))
        ));
    }

    // CT-FFI-09 (SEAM-10 0.3, S26): the fence results the shim reports, each mapped once.
    #[test]
    fn ct_ffi_09_fence_outcome_mapping() {
        use FenceMode::*;
        // The positive: a fence that proved quiescence.
        assert_eq!(
            fence_outcome(Drain, Ok(()), 1).ok(),
            Some(FenceOutcome::Fenced)
        );
        assert_eq!(
            fence_outcome(Stop, Ok(()), 1).ok(),
            Some(FenceOutcome::Fenced)
        );
        // No proof, by status or by the result's outcome field.
        let unproven = err(ShimStatus::FenceUnproven);
        assert_eq!(
            fence_outcome(Stop, unproven, 2).ok(),
            Some(FenceOutcome::Unproven)
        );
        assert_eq!(
            fence_outcome(Drain, err(ShimStatus::Internal), 2).ok(),
            Some(FenceOutcome::Unproven)
        );
        // A DRAIN still in progress is Draining, not an error and not Fenced.
        assert_eq!(
            fence_outcome(Drain, err(ShimStatus::Busy), 0).ok(),
            Some(FenceOutcome::Draining)
        );
        // BUSY from a STOP is not a drain: it stays an error, never swallowed.
        assert!(matches!(
            fence_outcome(Stop, err(ShimStatus::Busy), 0),
            Err(NativeError::Call {
                op: "engine_fence",
                ..
            })
        ));
        // Any other failure stays an error.
        assert!(matches!(
            fence_outcome(Drain, err(ShimStatus::Internal), 0),
            Err(NativeError::Call {
                op: "engine_fence",
                ..
            })
        ));
    }
}
