//! Engines and tasks (SEAM-10 §3.7-§3.10, §3.14; part B3b, plan R3).
//!
//! SEAM-10 INV-FFI-06/-09: every accepted task's regions are pinned and their `Arc`s held in the in-flight table until
//!   a `QUIESCED` completion is reaped; a completion without `QUIESCED` (withheld, or synthesized by an unproven
//!   fence) moves them to the context quarantine forever. Cancel, a dropped engine or a fence never release by
//!   themselves: only a reaped `QUIESCED` completion does.
//! SEAM-10 INV-FFI-07: `Completion::Ok` only for status 0, `QUIESCED` and the expected `bytes_out`.
//! SEAM-10 INV-FFI-10: exactly one completion per accepted submit; anything else is `ProtocolViolation`.

use std::cell::Cell;
use std::marker::PhantomData;
use std::sync::Arc;

use nv_stx_nvidia_sys::bindings_v1::{
    nvstx_engine_config_t, nvstx_handle_t, nvstx_hdr_t, nvstx_op_params_t, nvstx_op_t,
    nvstx_params_compress_t, nvstx_params_ec_t, nvstx_range_t,
};

use crate::context::NativeError;
use crate::device::Device;
use crate::ffi;
use crate::lifecycle::{InFlight, InFlightTable, LifecycleError, Outcome, ReapAction, reap_action};
use crate::region::{OwnerTag, RangeRef, RegionInner};
use crate::status::ShimStatus;

/// Engine kinds this build implements (SEAM-10 §3.7 numbering).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngineKind {
    Ec = 1,
    Decompress = 2,
    Dma = 4,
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

fn build(kind: EngineKind, op: &Op<'_>) -> Result<Built, NativeError> {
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
        };
        let handle = ffi::engine_open(dev.ctx.table(), dev.handle, kind as u32, &c)
            .map_err(call("engine_open"))?;
        Ok(Self {
            dev: dev.clone(),
            handle,
            kind,
            table: InFlightTable::default(),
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

    fn reap(
        &mut self,
        c: &nv_stx_nvidia_sys::bindings_v1::nvstx_completion_t,
    ) -> Result<Completion, LifecycleError> {
        let (f, outcome) = self
            .table
            .complete(c.task.raw, c.status, c.flags, c.bytes_out)?;
        let task = TaskId(c.task.raw);
        match reap_action(outcome) {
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
        Ok(match outcome {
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
        })
    }

    /// Reaps up to `max` completions into `out`; returns how many. A completion the table does not know is a
    /// `ProtocolViolation` (reported after the others are processed).
    pub fn poll(&mut self, out: &mut Vec<Completion>, max: usize) -> Result<usize, NativeError> {
        let cap = u32::try_from(max.min(1024)).unwrap_or(1024);
        let raw = ffi::poll(self.dev.ctx.table(), self.handle, cap).map_err(call("poll"))?;
        let mut violation = None;
        let mut n = 0;
        for c in &raw {
            match self.reap(c) {
                Ok(done) => {
                    out.push(done);
                    n += 1;
                }
                Err(e) => violation = Some(e),
            }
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
        fence_outcome(mode, r, res.outcome)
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
        }
        if let Err(e) = ffi::engine_close(self.dev.ctx.table(), self.handle) {
            tracing::warn!(status = ?e.status, message_id = e.message_id, "engine_close refused; engine left open");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err(status: ShimStatus) -> Result<(), ffi::CallError> {
        Err(ffi::CallError {
            status,
            message_id: 0,
            vendor_component: 0,
            message: String::new(),
        })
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
