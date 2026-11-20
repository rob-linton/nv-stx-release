// Engines, tasks and the completion contract (see engine.hpp).
//
// SEAM-10 INV-FFI-10: exactly one completion per accepted submit; a rejected submit holds no reference.
// SEAM-10 INV-FFI-07: success is status 0 and QUIESCED and bytes_out equal to the task length.
// SEAM-10 INV-FFI-06: region references are released only when a QUIESCED completion is reaped; a completion without
//   QUIESCED (withheld, or synthesized by a fence without proof) leaves its regions pinned, so they can never be
//   deregistered and reused while the device might still access them.
// SEAM-10 INV-FFI-08: a fence over a task whose completion never arrived synthesizes FENCE_UNPROVEN, not success.
// Work runs at poll/fence time, not inside submit, which models asynchronous completion (plan N4, S11).
#include "engine.hpp"

#include <sys/eventfd.h>
#include <unistd.h>

#include <cstring>
#include <new>

#include "codec.hpp"
#include "cuobj.hpp"
#include "fault.hpp"
#include "guard.hpp"
#include "messages.hpp"

namespace nvstx {

bool take_region_ref(Region &r) noexcept {
  uint32_t v = r.inflight.load(std::memory_order_acquire);
  for (;;) {
    if ((v & kRegionFlags) != 0 || (v & ~kRegionFlags) == ~kRegionFlags) return false;
    if (r.inflight.compare_exchange_weak(v, v + 1, std::memory_order_acq_rel, std::memory_order_acquire)) return true;
  }
}

void drop_region_ref(Region &r) noexcept { r.inflight.fetch_sub(1, std::memory_order_acq_rel); }

bool mark_region_dead_if_idle(Region &r) noexcept {
  uint32_t expected = 0;
  return r.inflight.compare_exchange_strong(expected, kRegionDead, std::memory_order_acq_rel);
}

bool lock_region_if_idle(Region &r) noexcept {
  uint32_t expected = 0;
  return r.inflight.compare_exchange_strong(expected, kRegionLocked, std::memory_order_acq_rel);
}

void unlock_region(Region &r) noexcept { r.inflight.store(0, std::memory_order_release); }

namespace {

void drop_refs(const Task &t) noexcept;
uint64_t task_range_bytes(const Task &t) noexcept;

nvstx_status_t fail(nvstx_error_detail_t *d, nvstx_status_t st, uint32_t id, const char *text) noexcept {
  return detail_fill(d, st, NVSTX_VC_SHIM, id, text);
}

nvstx_status_t from(nvstx_error_detail_t *d, HandleResult r) noexcept {
  if (r.status == NVSTX_OK) return NVSTX_OK;
  return detail_fill(d, r.status, NVSTX_VC_SHIM, r.message_id, "handle error");
}

void signal_locked(Engine &e) noexcept {
  // The eventfd is readable exactly when at least one completion is ready (plan N4).
  uint64_t v;
  if (!e.ready.empty()) {
    v = 1;
    if (e.efd >= 0 && ::write(e.efd, &v, sizeof v) < 0) { /* EAGAIN: already signalled */ }
  } else if (e.efd >= 0) {
    while (::read(e.efd, &v, sizeof v) > 0) {
    }
  }
}

void record_history_locked(Engine &e, uint64_t correlation) noexcept {
  e.history[e.history_next] = correlation;
  e.history_next = (e.history_next + 1) % 64;
  if (e.history_count < 64) ++e.history_count;
}

void push_ready_locked(Engine &e, const std::shared_ptr<Task> &t, nvstx_status_t st, uint32_t flags,
                       uint64_t bytes_out, int64_t vendor_code, uint32_t component) {
  nvstx_completion_t c;
  std::memset(&c, 0, sizeof c);
  c.struct_size = sizeof c;
  c.struct_version = 1;
  c.task = t->handle;
  c.correlation_id = t->correlation_id;
  c.status = st;
  c.flags = flags;
  c.vendor_code = vendor_code;
  c.vendor_component = component;
  c.bytes_out = bytes_out;
  e.ready.push_back(c);      // may throw bad_alloc: the task is then still owned by its previous list
  try {
    e.ready_tasks.push_back(t);
  } catch (...) {
    e.ready.pop_back();
    throw;
  }
  t->state = TaskState::Ready;
  record_history_locked(e, t->correlation_id);
  signal_locked(e);
}

// Cancels every queued task: CANCELLED + NOT_STARTED + QUIESCED (the device never saw them).
void cancel_queued_locked(Engine &e) {
  while (!e.queued.empty()) {
    std::shared_ptr<Task> t = e.queued.front();
    push_ready_locked(e, t, NVSTX_E_CANCELLED, NVSTX_CF_CANCELLED_NOT_STARTED, 0, 0, NVSTX_VC_SHIM);
    e.queued.pop_front();
  }
}

// Task 2b-i: turns one finished device task into its completion. Unchanged from the synchronous loop: INV-FFI-07 and
// the Complete fault point.
void finish_locked(Context &ctx, Engine &e, const std::shared_ptr<Task> &t, nvstx_status_t xs, uint64_t produced,
                   bool quiesced = true, int64_t vendor_code = 0, uint32_t vendor_component = 0) {
  // Task 2b-ii: a failure the device could not prove finished carries no QUIESCED; its regions stay pinned.
  if (xs != NVSTX_OK && !quiesced) {
    const uint32_t vc = vendor_component != 0 ? vendor_component : NVSTX_VC_DOCA;
    push_ready_locked(e, t, xs, 0, 0, vendor_code, vc);
    ctx.log.push(kLogError, vc, msg::kFenceUnproven, "device error without proof of quiescence: pinned");
    return;
  }
  // SEAM-10 INV-FFI-07: success is status 0, QUIESCED and bytes_out equal to the expected length.
  if (xs == NVSTX_OK && produced != t->expected_bytes) xs = NVSTX_E_DATA_INTEGRITY;
  if (xs != NVSTX_OK) {
    // The device is done with the memory (QUIESCED); no bytes are reported as produced.
    push_ready_locked(e, t, xs, NVSTX_CF_QUIESCED, 0, vendor_code,
                      vendor_component != 0 ? vendor_component : NVSTX_VC_SHIM);
    ctx.log.push(kLogWarn, NVSTX_VC_SHIM, msg::kDataIntegrity, "task failed: data integrity");
    return;
  }
  const fault::Action c = fault::hit(fault::Point::Complete);
  if (c == fault::Action::DropCompletion) {
    t->state = TaskState::Lost;
    e.lost.push_back(t);  // stays outstanding until a fence synthesizes FENCE_UNPROVEN
    ctx.log.push(kLogWarn, NVSTX_VC_SHIM, msg::kInjectedFault, "completion dropped");
  } else if (c == fault::Action::WithholdQuiesced) {
    push_ready_locked(e, t, NVSTX_OK, 0, produced, 0, NVSTX_VC_SHIM);
  } else if (c == fault::Action::VendorError) {
    // S0.9 task 5 (CT-FFI-10): a vendor error completion for a task the device ran. No profile records
    // fence_proof = "vendor-documented", so it carries no QUIESCED and no bytes (seam 0.3, S30).
    // SEAM-10 INV-FFI-08: without quiescence proof the task's regions stay pinned (quarantine).
    push_ready_locked(e, t, NVSTX_E_DEVICE_ERROR, 0, 0, -1, NVSTX_VC_DOCA);
    ctx.log.push(kLogError, NVSTX_VC_DOCA, msg::kFenceUnproven, "injected vendor error without proof: pinned");
  } else if (c == fault::Action::Delay) {
    // Visible from the next poll: build it in `ready`, then move it to `delayed`.
    push_ready_locked(e, t, NVSTX_OK, NVSTX_CF_QUIESCED, produced, 0, NVSTX_VC_SHIM);
    e.delayed.push_back(e.ready.back());
    e.delayed_tasks.push_back(e.ready_tasks.back());
    e.ready.pop_back();
    e.ready_tasks.pop_back();
    signal_locked(e);
  } else {
    push_ready_locked(e, t, NVSTX_OK, NVSTX_CF_QUIESCED, produced, 0, NVSTX_VC_SHIM);
  }
}

// Task 2b-i: collects every task the backend has finished, in the order it reports them. A task leaves `in_device`
// only here, so its region references stay held for as long as the device may touch the memory (INV-FFI-06).
void drain_device_locked(Context &ctx, Engine &e) {
  Done done[8];
  uint32_t n = 0;
  while (!e.in_device.empty() && (n = backend().progress(e, done, 8)) > 0) {
    for (uint32_t i = 0; i < n; ++i) {
      std::shared_ptr<Task> t;
      for (auto it = e.in_device.begin(); it != e.in_device.end(); ++it)
        if (it->get() == done[i].task) {
          t = *it;
          e.in_device.erase(it);
          break;
        }
      if (!t) continue;  // a backend reporting a task it never got: ignored, never released
      finish_locked(ctx, e, t, done[i].status, done[i].produced, done[i].quiesced, done[i].vendor_code,
                    done[i].vendor_component);
    }
  }
}

// Runs the queued tasks. An exception from a fault point before the work completes the task as not started and is
// rethrown to the caller's guard (engine-scope fail-stop for anything but bad_alloc). Task 2b-i: each task is handed
// to the backend (`submit`) and whatever it has finished is collected right away (`progress`), so the null backend,
// which finishes at once, keeps the same per-task order of fault points and completions as before.
void run_queue_locked(Context &ctx, Engine &e) {
  drain_device_locked(ctx, e);  // anything a real device finished since the last call
  while (!e.queued.empty()) {
    std::shared_ptr<Task> t = e.queued.front();
    fault::Action a = fault::Action::None;
    try {
      a = fault::hit(fault::Point::Execute);
      fault::throw_if_requested(a);
    } catch (const std::bad_alloc &) {
      push_ready_locked(e, t, NVSTX_E_NO_MEMORY, NVSTX_CF_CANCELLED_NOT_STARTED, 0, 0, NVSTX_VC_SHIM);
      e.queued.pop_front();
      ctx.log.push(kLogWarn, NVSTX_VC_SHIM, msg::kInjectedFault, "execute: bad_alloc, task not started");
      throw;
    } catch (...) {
      push_ready_locked(e, t, NVSTX_E_INTERNAL_EXCEPTION, NVSTX_CF_CANCELLED_NOT_STARTED, 0, 0, NVSTX_VC_SHIM);
      e.queued.pop_front();
      e.failed.store(true, std::memory_order_release);
      ctx.log.push(kLogError, NVSTX_VC_SHIM, msg::kEngineFailed, "execute: exception, engine fail-stopped");
      throw;
    }
    e.queued.pop_front();
    if (a == fault::Action::VendorError) {
      // The simulated device rejected the task before touching memory: QUIESCED, no bytes.
      push_ready_locked(e, t, NVSTX_E_DEVICE_ERROR, NVSTX_CF_QUIESCED, 0, -1, NVSTX_VC_DOCA);
      ctx.log.push(kLogWarn, NVSTX_VC_DOCA, msg::kSimulatedVendorError, "simulated vendor error");
      continue;
    }
    const nvstx_status_t ss = backend().submit(e, *t);
    if (ss != NVSTX_OK) {
      // The backend refused the task before touching memory: QUIESCED, no bytes.
      push_ready_locked(e, t, ss, NVSTX_CF_QUIESCED, 0, 0, NVSTX_VC_SHIM);
      ctx.log.push(kLogWarn, NVSTX_VC_SHIM, msg::kEngineNotImplemented, "backend refused the task");
      continue;
    }
    e.in_device.push_back(t);
    drain_device_locked(ctx, e);
  }
}

// Releases one reaped task. Region references go back only for QUIESCED completions; otherwise the regions stay
// pinned (quarantine): the owner can never deregister memory the device might still access.
void reap_locked(Context &ctx, Engine &e, const std::shared_ptr<Task> &t, uint32_t flags) noexcept {
  if ((flags & NVSTX_CF_QUIESCED) != 0) {
    drop_refs(*t);  // SEAM-10 INV-FFI-06: every range's reference, only on a QUIESCED reap
    // SEAM-10 INV-FFI-32: the token is free again only once the device is proven done with its task; without
    // QUIESCED it stays taken, so no second operation can run on a descriptor the device may still use.
    if (!t->cuobj_token.empty()) e.cuobj_tokens.erase(t->cuobj_token);
  } else {
    ctx.log.push(kLogWarn, NVSTX_VC_SHIM, msg::kFenceUnproven, "completion without QUIESCED: regions stay pinned");
  }
  t->state = TaskState::Reaped;
  ctx.tasks.destroy(t->handle);  // the completion's task handle is stale once returned (§3.8)
  --e.outstanding;
}

// §2.3 validation of one range; owner tag before bounds, so a mismatched caller learns nothing about the region.
nvstx_status_t check_range(Context &ctx, const Engine &e, const nvstx_range_t &rg, uint64_t owner, uint32_t need,
                           RangeRef *out, nvstx_error_detail_t *d) {
  std::shared_ptr<Region> r;
  const HandleResult hr = ctx.regions.lookup(rg.region, &r);
  if (hr.status != NVSTX_OK) return from(d, hr);
  if (r->dev.get() != e.dev.get()) return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInvalidOp, "region on another device");
  // SEAM-10 INV-FFI-18: the op's owner tag must equal every referenced region's tag.
  if (r->owner_tag.load(std::memory_order_acquire) != owner)
    return fail(d, NVSTX_E_OWNER_MISMATCH, msg::kOwnerMismatch, "owner tag mismatch");
  if ((r->access & need) != need) return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kAccessDenied, "access not granted");
  if (rg.length == 0) return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInvalidOp, "zero-length range");
  // SEAM-10 INV-FFI-05: overflow-checked bounds, checked again here although Rust checks first.
  if (rg.offset > r->len || rg.length > r->len - rg.offset)
    return fail(d, NVSTX_E_OUT_OF_BOUNDS, msg::kOutOfBounds, "range outside the region");
  *out = RangeRef{std::move(r), rg.offset, rg.length};
  return NVSTX_OK;
}

bool overlaps(const RangeRef &a, const RangeRef &b) noexcept {
  return a.region == b.region && a.offset < b.offset + b.length && b.offset < a.offset + a.length;
}

bool params_zero_from(const nvstx_op_t *op, size_t from) noexcept {
  for (size_t i = from; i < sizeof op->params.raw; ++i)
    if (op->params.raw[i] != 0) return false;
  return true;
}

// Validates and resolves `n` ranges. Callers check `n` against the parameters and limits first (SEAM-10 INV-FFI-05:
// counts before any array is read).
nvstx_status_t collect(Context &ctx, const Engine &e, const nvstx_range_t *rs, uint32_t n, uint64_t owner,
                       uint32_t need, std::vector<RangeRef> *out, nvstx_error_detail_t *d) {
  out->reserve(n);
  for (uint32_t i = 0; i < n; ++i) {
    RangeRef r;
    const nvstx_status_t st = check_range(ctx, e, rs[i], owner, need, &r, d);
    if (st != NVSTX_OK) return st;
    out->push_back(std::move(r));
  }
  return NVSTX_OK;
}

// No destination may alias a source or another destination (the software codecs and DOCA read and write in place).
nvstx_status_t check_disjoint(const Task &t, nvstx_error_detail_t *d) {
  for (size_t i = 0; i < t.dst.size(); ++i) {
    for (const RangeRef &s : t.src)
      if (overlaps(t.dst[i], s)) return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInvalidOp, "destination overlaps a source");
    for (size_t j = i + 1; j < t.dst.size(); ++j)
      if (overlaps(t.dst[i], t.dst[j])) return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInvalidOp, "destinations overlap");
  }
  return NVSTX_OK;
}

nvstx_status_t validate_dma(Context &ctx, const Engine &e, const nvstx_op_t *op, const nvstx_engine_caps_t &caps,
                            Task *t, nvstx_error_detail_t *d) {
  if (op->op_kind != NVSTX_OP_DMA_COPY) return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInvalidOp, "op not for engine");
  if ((op->op_flags & ~NVSTX_OPF_IN_PLACE) != 0)
    return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInvalidOp, "unknown op flag");
  if (!params_zero_from(op, 0)) return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kReservedNonZero, "DMA takes no parameters");
  // max_sge is 1 for the null DMA engine; more ranges are refused, never split (INV-FFI-20).
  if (op->n_src != 1 || op->n_dst != 1)
    return fail(d, NVSTX_E_LIMIT_EXCEEDED, msg::kTaskTooLarge, "more ranges than max_sge");
  nvstx_status_t st = collect(ctx, e, op->src, 1, op->owner_tag, NVSTX_ACCESS_LOCAL_READ, &t->src, d);
  if (st != NVSTX_OK) return st;
  st = collect(ctx, e, op->dst, 1, op->owner_tag, NVSTX_ACCESS_LOCAL_WRITE, &t->dst, d);
  if (st != NVSTX_OK) return st;
  const RangeRef &src = t->src[0], &dst = t->dst[0];
  if (src.length != dst.length)
    return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInvalidOp, "source and destination lengths differ");
  if (src.length > caps.max_task_bytes)
    return fail(d, NVSTX_E_LIMIT_EXCEEDED, msg::kTaskTooLarge, "task larger than max_task_bytes");
  if ((op->op_flags & NVSTX_OPF_IN_PLACE) == 0 && overlaps(src, dst))
    return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInvalidOp, "overlap without IN_PLACE");
  t->expected_bytes = src.length;
  return NVSTX_OK;
}

uint32_t popcount64(uint64_t v) noexcept { return static_cast<uint32_t>(__builtin_popcountll(v)); }

nvstx_status_t validate_ec(Context &ctx, const Engine &e, const nvstx_op_t *op, const nvstx_engine_caps_t &caps,
                           Task *t, nvstx_error_detail_t *d) {
  const bool encode = op->op_kind == NVSTX_OP_EC_ENCODE;
  if (!encode && op->op_kind != NVSTX_OP_EC_DECODE)
    return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInvalidOp, "op not for engine");
  if (op->op_flags != 0) return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInvalidOp, "unknown op flag");
  const nvstx_params_ec_t &p = op->params.ec;
  if (p.reserved != 0 || !params_zero_from(op, sizeof(nvstx_params_ec_t)))
    return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kReservedNonZero, "reserved EC parameter bytes not zero");
  if (p.matrix_kind != codec::kEcMatrixCauchyGf256 ||
      (caps.algorithms & (1ull << (16 + codec::kEcMatrixCauchyGf256))) == 0)
    return fail(d, NVSTX_E_UNSUPPORTED, msg::kUnsupportedAlgorithm, "EC matrix kind not supported");
  if (p.k == 0 || p.m == 0) return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInvalidOp, "k and m must be nonzero");
  // SEAM-10 INV-FFI-20: over the engine's limits is refused, never split.
  if (p.k > caps.max_ec_k || p.m > caps.max_ec_m)
    return fail(d, NVSTX_E_LIMIT_EXCEEDED, msg::kTaskTooLarge, "k or m above the engine limit");
  if (p.block_size == 0 || caps.block_size_multiple == 0 || p.block_size % caps.block_size_multiple != 0)
    return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInvalidOp, "block_size not a positive multiple of the granularity");
  if (p.block_size > caps.max_task_bytes)
    return fail(d, NVSTX_E_LIMIT_EXCEEDED, msg::kTaskTooLarge, "block larger than max_task_bytes");
  uint32_t want_dst;
  if (encode) {
    if (p.present_mask != 0 || p.target_mask != 0)
      return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInvalidOp, "masks are for EC_DECODE");
    want_dst = p.m;
  } else {
    const uint32_t total = static_cast<uint32_t>(p.k) + p.m;  // <= 40 by the limits above
    const uint64_t valid = (1ull << total) - 1;
    if ((p.present_mask & ~valid) != 0 || popcount64(p.present_mask) != p.k)
      return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInvalidOp, "present_mask must name exactly k blocks");
    if (p.target_mask == 0 || (p.target_mask & ~valid) != 0 || (p.target_mask & p.present_mask) != 0)
      return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInvalidOp, "target_mask must name missing blocks");
    want_dst = popcount64(p.target_mask);
  }
  // SEAM-10 INV-FFI-05: the counts are checked before either range array is read.
  if (op->n_src != p.k || op->n_dst != want_dst)
    return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInvalidOp, "range counts do not match k, m and the masks");
  nvstx_status_t st = collect(ctx, e, op->src, op->n_src, op->owner_tag, NVSTX_ACCESS_LOCAL_READ, &t->src, d);
  if (st != NVSTX_OK) return st;
  st = collect(ctx, e, op->dst, op->n_dst, op->owner_tag, NVSTX_ACCESS_LOCAL_WRITE, &t->dst, d);
  if (st != NVSTX_OK) return st;
  for (const RangeRef &r : t->src)
    if (r.length != p.block_size) return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInvalidOp, "range length != block_size");
  for (const RangeRef &r : t->dst)
    if (r.length != p.block_size) return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInvalidOp, "range length != block_size");
  st = check_disjoint(*t, d);
  if (st != NVSTX_OK) return st;
  t->ec = p;
  t->expected_bytes = static_cast<uint64_t>(want_dst) * p.block_size;
  return NVSTX_OK;
}

nvstx_status_t validate_compress(Context &ctx, const Engine &e, const nvstx_op_t *op, const nvstx_engine_caps_t &caps,
                                 Task *t, nvstx_error_detail_t *d) {
  // BF3 has no compression engine (SEAM-10 §3.7): COMPRESS is UNSUPPORTED; the null backend mirrors that contract.
  if (op->op_kind == NVSTX_OP_COMPRESS)
    return fail(d, NVSTX_E_UNSUPPORTED, msg::kUnsupportedAlgorithm, "compression not supported by this engine");
  if (op->op_kind != NVSTX_OP_DECOMPRESS) return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInvalidOp, "op not for engine");
  if (op->op_flags != 0) return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInvalidOp, "unknown op flag");
  const nvstx_params_compress_t &p = op->params.compress;
  if (p.reserved != 0 || !params_zero_from(op, sizeof(nvstx_params_compress_t)))
    return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kReservedNonZero, "reserved compress parameter bytes not zero");
  const bool known = p.codec == NVSTX_CODEC_LZ4 || p.codec == NVSTX_CODEC_DEFLATE;
  if (!known || (caps.algorithms & (1ull << (p.codec - 1))) == 0)
    return fail(d, NVSTX_E_UNSUPPORTED, msg::kUnsupportedAlgorithm, "codec not supported");
  if (op->n_src != 1 || op->n_dst != 1)
    return fail(d, NVSTX_E_LIMIT_EXCEEDED, msg::kTaskTooLarge, "more ranges than max_sge");
  nvstx_status_t st = collect(ctx, e, op->src, 1, op->owner_tag, NVSTX_ACCESS_LOCAL_READ, &t->src, d);
  if (st != NVSTX_OK) return st;
  st = collect(ctx, e, op->dst, 1, op->owner_tag, NVSTX_ACCESS_LOCAL_WRITE, &t->dst, d);
  if (st != NVSTX_OK) return st;
  if (p.expected_out == 0 || p.expected_out > t->dst[0].length)
    return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInvalidOp, "expected_out must be in 1..destination length");
  if (t->src[0].length > caps.max_task_bytes || p.expected_out > caps.max_task_bytes)
    return fail(d, NVSTX_E_LIMIT_EXCEEDED, msg::kTaskTooLarge, "task larger than max_task_bytes");
  st = check_disjoint(*t, d);
  if (st != NVSTX_OK) return st;
  t->compress = p;
  t->expected_bytes = p.expected_out;  // SEAM-10 INV-FFI-07: success needs bytes_out == expected_out
  return NVSTX_OK;
}

// S0.9 task 3: CUOBJ_PULL (client -> server: the vendor reads the client's window into the local ranges) and
// CUOBJ_PUSH (server -> client: the local ranges are written into the client's window). SEAM-10 §3.7 rule 8, checked
// here before any vendor call and again in Rust (engine.rs) first.
nvstx_status_t validate_cuobj(Context &ctx, const Engine &e, const nvstx_op_t *op, const nvstx_engine_caps_t &caps,
                              Task *t, nvstx_error_detail_t *d) {
  const bool push = op->op_kind == NVSTX_OP_CUOBJ_PUSH;
  if (!push && op->op_kind != NVSTX_OP_CUOBJ_PULL)
    return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInvalidOp, "op not for engine");
  if (op->op_flags != 0) return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInvalidOp, "unknown op flag");
  const nvstx_params_cuobj_t &p = op->params.cuobj;
  if (p.reserved != 0 || !params_zero_from(op, sizeof(nvstx_params_cuobj_t)))
    return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kReservedNonZero, "reserved cuObject parameter bytes not zero");
  // The local ranges are the sources of a PUSH and the destinations of a PULL; the other side has none.
  const uint32_t n_local = push ? op->n_src : op->n_dst;
  const nvstx_range_t *local = push ? op->src : op->dst;
  if ((push ? op->n_dst : op->n_src) != 0)
    return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInvalidOp, "cuObject ops have local ranges on one side only");
  if (n_local == 0 || local == nullptr) return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kNullArgument, "missing ranges");
  // SEAM-10 INV-FFI-20: the counts and limits are checked (INV-FFI-05) before the range array or the token is read;
  // over a limit is LIMIT_EXCEEDED, never split.
  if (n_local > caps.max_sge) return fail(d, NVSTX_E_LIMIT_EXCEEDED, msg::kTaskTooLarge, "more ranges than max_sge");
  if (p.length > caps.max_task_bytes)
    return fail(d, NVSTX_E_LIMIT_EXCEEDED, msg::kTaskTooLarge, "task larger than max_task_bytes");
  if (p.token == nullptr || p.token_len == 0)
    return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kNullArgument, "missing token");
  if (p.token_len > caps.max_token_len)
    return fail(d, NVSTX_E_LIMIT_EXCEEDED, msg::kCuobjToken, "token longer than max_token_len");
  // SEAM-10 INV-FFI-05: the window must lie inside the descriptor's authorized range wherever that range is known
  // (§3.7 rule 8).
  // The shim knows it only from the P-5 descriptor format, so a token that does not parse as one is refused: the
  // check fails closed instead of passing an unchecked window to the vendor library.
  cuobj::Descriptor desc;
  if (!cuobj::parse_descriptor(p.token, p.token_len, &desc))
    return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kCuobjToken, "token is not a cuObject RDMA descriptor");
  uint64_t remote = 0;
  if (p.length == 0 || !cuobj::window_inside(desc, p.remote_offset, p.length, &remote))
    return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kCuobjToken, "window outside the descriptor's region");
  const uint32_t need = push ? NVSTX_ACCESS_LOCAL_READ : NVSTX_ACCESS_LOCAL_WRITE;
  nvstx_status_t st = collect(ctx, e, local, n_local, op->owner_tag, need, push ? &t->src : &t->dst, d);
  if (st != NVSTX_OK) return st;
  // SEAM-10 INV-FFI-05: the sum is overflow-checked; the length must be exactly the local ranges' total.
  uint64_t sum = 0;
  for (const RangeRef &r : push ? t->src : t->dst)
    if (__builtin_add_overflow(sum, r.length, &sum))
      return fail(d, NVSTX_E_LIMIT_EXCEEDED, msg::kTaskTooLarge, "local ranges overflow");
  if (sum != p.length)
    return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInvalidOp, "length differs from the local ranges' total");
  st = check_disjoint(*t, d);  // destinations of a PULL never overlap one another
  if (st != NVSTX_OK) return st;
  t->cuobj_token.assign(reinterpret_cast<const char *>(p.token), p.token_len);
  t->cuobj_remote = remote;
  t->expected_bytes = p.length;  // SEAM-10 INV-FFI-07: success needs bytes_out == length
  return NVSTX_OK;
}

nvstx_status_t validate_op(Context &ctx, const Engine &e, const nvstx_op_t *op, Task *t, nvstx_error_detail_t *d) {
  if (op == nullptr) return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kNullArgument, "null op");
  if (op->hdr.struct_size < sizeof(nvstx_op_t))
    return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kBadStructSize, "struct_size too small");
  if (op->hdr.required_flags != 0)
    return fail(d, NVSTX_E_ABI_MISMATCH, msg::kUnknownRequiredFlag, "unknown required flag");
  if (op->key.raw != NVSTX_HANDLE_NULL_RAW || op->peer.raw != NVSTX_HANDLE_NULL_RAW)
    return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInvalidOp, "key/peer not used by this engine");
  // cuObject ops have ranges on one side only; validate_cuobj checks them.
  if (e.kind != NVSTX_ENGINE_CUOBJ_SERVER &&
      (op->n_src == 0 || op->n_dst == 0 || op->src == nullptr || op->dst == nullptr))
    return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kNullArgument, "missing ranges");
  nvstx_engine_caps_t caps[kEngineKinds];
  backend().capabilities(e.dev->index, caps);
  const nvstx_engine_caps_t &c = caps[e.kind - 1];
  switch (e.kind) {
    case NVSTX_ENGINE_DOCA_DMA: return validate_dma(ctx, e, op, c, t, d);
    case NVSTX_ENGINE_DOCA_EC: return validate_ec(ctx, e, op, c, t, d);
    case NVSTX_ENGINE_DOCA_COMPRESS: return validate_compress(ctx, e, op, c, t, d);
    case NVSTX_ENGINE_CUOBJ_SERVER: return validate_cuobj(ctx, e, op, c, t, d);
    default: return fail(d, NVSTX_E_UNSUPPORTED, msg::kEngineNotImplemented, "engine not implemented in this build");
  }
}

void drop_refs(const Task &t) noexcept {
  for (const RangeRef &r : t.src) drop_region_ref(*r.region);
  for (const RangeRef &r : t.dst) drop_region_ref(*r.region);
}

uint64_t task_range_bytes(const Task &t) noexcept {
  uint64_t n = 0;
  for (const RangeRef &r : t.src) n += r.length;
  for (const RangeRef &r : t.dst) n += r.length;
  return n;
}

}  // namespace

nvstx_status_t engine_submit(Context &ctx, const std::shared_ptr<Engine> &eng, const nvstx_op_t *op,
                             nvstx_handle_t *out_task, nvstx_error_detail_t *d) {
  if (out_task == nullptr) return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kNullArgument, "null out_task");
  auto t = std::make_shared<Task>();  // may throw bad_alloc: no reference is held yet
  t->engine = eng;
  t->op_kind = op != nullptr ? op->op_kind : 0;
  t->correlation_id = op != nullptr ? op->correlation_id : 0;
  nvstx_status_t st = validate_op(ctx, *eng, op, t.get(), d);
  if (st != NVSTX_OK) return st;
  fault::throw_if_requested(fault::hit(fault::Point::Submit));  // before any reference is taken

  std::lock_guard<std::mutex> lock(eng->mu);
  if (eng->closed) return fail(d, NVSTX_E_STALE_HANDLE, msg::kStaleHandle, "engine closed");
  if (eng->failed.load(std::memory_order_acquire))
    return fail(d, NVSTX_E_INTERNAL, msg::kEngineFailed, "engine fail-stopped");
  if (eng->outstanding >= eng->max_outstanding) return fail(d, NVSTX_E_QUEUE_FULL, msg::kQueueFull, "queue full");
  // SEAM-10 INV-FFI-32: at most one outstanding cuObject task per token on this engine. Checked and taken under the
  // engine lock, so two concurrent submits on one token cannot both pass.
  if (!t->cuobj_token.empty() && eng->cuobj_tokens.count(t->cuobj_token) != 0)
    return fail(d, NVSTX_E_BUSY, msg::kCuobjTokenBusy, "a task on this token is still outstanding");

  const auto refused = [&](const Region &r) -> nvstx_status_t {
    if ((r.inflight.load(std::memory_order_acquire) & kRegionDead) != 0)
      return fail(d, NVSTX_E_STALE_HANDLE, msg::kStaleHandle, "region deregistered");
    return fail(d, NVSTX_E_BUSY, msg::kBusy, "region being relabelled or rekeyed");
  };
  // One reference per range, sources then destinations; a refusal gives back the ones already taken.
  std::vector<RangeRef *> all;
  all.reserve(t->src.size() + t->dst.size());
  for (RangeRef &r : t->src) all.push_back(&r);
  for (RangeRef &r : t->dst) all.push_back(&r);
  for (size_t i = 0; i < all.size(); ++i) {
    if (!take_region_ref(*all[i]->region)) {
      for (size_t j = 0; j < i; ++j) drop_region_ref(*all[j]->region);
      return refused(*all[i]->region);
    }
  }
  fault::pause(fault::Pause::SubmitRefsTaken);  // FAULT_INJECTION test hook (plan E7); no-op otherwise
  // SEAM-10 INV-FFI-18: re-check the owner tags with the references held. A relabel needs an idle region (it locks
  // it by compare-and-swap from 0), so from here on the tags cannot change under this task.
  for (const RangeRef *r : all) {
    if (r->region->owner_tag.load(std::memory_order_acquire) != op->owner_tag) {
      drop_refs(*t);
      return fail(d, NVSTX_E_OWNER_MISMATCH, msg::kOwnerMismatch, "owner tag mismatch");
    }
  }
  // From here a failure must give the references back: a rejected submit holds no reference (INV-FFI-10).
  try {
    const HandleResult hr = ctx.tasks.create(t, &t->handle);
    if (hr.status != NVSTX_OK) {
      drop_refs(*t);
      return from(d, hr);
    }
    try {
      if (!t->cuobj_token.empty()) eng->cuobj_tokens.insert(t->cuobj_token);  // released in reap_locked
    } catch (...) {
      ctx.tasks.destroy(t->handle);
      throw;
    }
    try {
      eng->queued.push_back(t);
    } catch (...) {
      if (!t->cuobj_token.empty()) eng->cuobj_tokens.erase(t->cuobj_token);
      ctx.tasks.destroy(t->handle);
      throw;
    }
  } catch (...) {
    drop_refs(*t);
    throw;
  }
  ++eng->outstanding;
  *out_task = t->handle;
  return NVSTX_OK;
}

nvstx_status_t engine_poll(Context &ctx, Engine &eng, nvstx_completion_t *out, uint32_t cap, uint32_t *n_out,
                           nvstx_error_detail_t *d) {
  if (n_out == nullptr || (cap > 0 && out == nullptr))
    return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kNullArgument, "null output");
  *n_out = 0;
  std::lock_guard<std::mutex> lock(eng.mu);
  // Delayed completions (FAULT_INJECTION `delay`) become visible on the poll after the one that produced them.
  for (size_t i = 0; i < eng.delayed.size(); ++i) {
    eng.ready.push_back(eng.delayed[i]);
    eng.ready_tasks.push_back(eng.delayed_tasks[i]);
  }
  eng.delayed.clear();
  eng.delayed_tasks.clear();
  // Task 2b-ii (plan E5): a fail-stopped engine still collects what its device finishes; never-started tasks are
  // cancelled, tasks already in the device are never released before their completion arrives.
  if (eng.failed.load(std::memory_order_acquire)) {
    cancel_queued_locked(eng);
    drain_device_locked(ctx, eng);
  } else {
    run_queue_locked(ctx, eng);
  }
  uint32_t n = 0;
  while (n < cap && !eng.ready.empty()) {
    const nvstx_completion_t c = eng.ready.front();
    std::shared_ptr<Task> t = eng.ready_tasks.front();
    out[n++] = c;
    eng.ready.pop_front();
    eng.ready_tasks.erase(eng.ready_tasks.begin());
    reap_locked(ctx, eng, t, c.flags);
  }
  *n_out = n;
  signal_locked(eng);
  return NVSTX_OK;
}

nvstx_status_t engine_cancel(Context &ctx, nvstx_handle_t task, nvstx_error_detail_t *d) {
  std::shared_ptr<Task> t;
  const HandleResult hr = ctx.tasks.lookup(task, &t);
  if (hr.status != NVSTX_OK) return from(d, hr);
  std::shared_ptr<Engine> eng = t->engine.lock();
  if (!eng) return fail(d, NVSTX_E_STALE_HANDLE, msg::kStaleHandle, "engine gone");
  std::lock_guard<std::mutex> lock(eng->mu);
  if (t->state == TaskState::Reaped) return fail(d, NVSTX_E_STALE_HANDLE, msg::kStaleHandle, "task completed");
  if (t->state != TaskState::Queued)
    return fail(d, NVSTX_E_NOT_CANCELLABLE, msg::kNotCancellable, "task already reached the device");
  for (auto it = eng->queued.begin(); it != eng->queued.end(); ++it) {
    if (it->get() == t.get()) {
      push_ready_locked(*eng, t, NVSTX_E_CANCELLED, NVSTX_CF_CANCELLED_NOT_STARTED, 0, 0, NVSTX_VC_SHIM);
      eng->queued.erase(it);
      return NVSTX_OK;
    }
  }
  return fail(d, NVSTX_E_INTERNAL, msg::kNotCancellable, "queued task not found");  // unreachable by construction
}

nvstx_status_t engine_fence(Context &ctx, Engine &eng, uint32_t mode, nvstx_fence_result_t *out,
                            nvstx_error_detail_t *d) {
  if (mode != NVSTX_FENCE_MODE_DRAIN && mode != NVSTX_FENCE_MODE_STOP)
    return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInvalidOp, "unknown fence mode");
  if (out == nullptr || out->hdr.struct_size < sizeof(nvstx_fence_result_t))
    return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kBadStructSize, "fence result too small");
  std::lock_guard<std::mutex> lock(eng.mu);
  for (size_t i = 0; i < eng.delayed.size(); ++i) {
    eng.ready.push_back(eng.delayed[i]);
    eng.ready_tasks.push_back(eng.delayed_tasks[i]);
  }
  eng.delayed.clear();
  eng.delayed_tasks.clear();
  if (mode == NVSTX_FENCE_MODE_STOP || eng.failed.load(std::memory_order_acquire)) {
    cancel_queued_locked(eng);
    drain_device_locked(ctx, eng);
  } else {
    run_queue_locked(ctx, eng);
  }
  // Task 2b-ii (plan E5): DRAIN waits for completions via poll (SEAM-10 §3.6 row 25; Draining state, §3.10). On a
  // healthy engine, tasks a real device still holds are draining, not lost: BUSY, nothing synthesized or released,
  // and the caller polls and fences again. The shim never times a task out (deadlines live in Rust).
  if (mode == NVSTX_FENCE_MODE_DRAIN && !eng.failed.load(std::memory_order_acquire) && !eng.in_device.empty()) {
    const uint32_t caller_size = out->hdr.struct_size;
    std::memset(out, 0, sizeof(nvstx_fence_result_t));
    out->hdr.struct_size = sizeof(nvstx_fence_result_t) <= caller_size ? sizeof(nvstx_fence_result_t) : caller_size;
    out->hdr.struct_version = 1;
    return fail(d, NVSTX_E_BUSY, msg::kBusy, "drain incomplete: tasks still in the device; poll and fence again");
  }
  uint32_t synthesized = 0;
  uint64_t quarantined = 0;
  // Task 2b-ii (plan E5): STOP, or a fail-stopped engine: a task still in the device after the drain has no proof of
  // completion (fence_proof is qualify-in-M0): FENCE_UNPROVEN, SYNTHESIZED, never QUIESCED, memory stays pinned. If
  // the device later reports it, drain_device_locked no longer finds it and ignores the report; its references are
  // never released. SEAM-10 INV-FFI-09: nor is the Task itself (`fenced`), so no later task can take its address and
  // with it the late report. Reserved first: a bad_alloc here changes nothing.
  eng.fenced.reserve(eng.fenced.size() + eng.in_device.size() + eng.lost.size());
  while (!eng.in_device.empty()) {
    std::shared_ptr<Task> t = eng.in_device.back();
    eng.in_device.pop_back();
    push_ready_locked(eng, t, NVSTX_E_FENCE_UNPROVEN, NVSTX_CF_SYNTHESIZED, 0, 0, NVSTX_VC_SHIM);
    eng.fenced.push_back(t);
    ++synthesized;
    quarantined += task_range_bytes(*t);
  }
  while (!eng.lost.empty()) {
    std::shared_ptr<Task> t = eng.lost.back();
    // SEAM-10 INV-FFI-08: no proof that the device is done: FENCE_UNPROVEN, SYNTHESIZED, never QUIESCED.
    push_ready_locked(eng, t, NVSTX_E_FENCE_UNPROVEN, NVSTX_CF_SYNTHESIZED, 0, 0, NVSTX_VC_SHIM);
    eng.fenced.push_back(t);
    eng.lost.pop_back();
    ++synthesized;
    quarantined += task_range_bytes(*t);
  }
  const uint32_t outcome = synthesized > 0 ? NVSTX_FENCE_UNPROVEN : NVSTX_FENCE_FENCED;
  eng.fence_state = outcome;
  const uint32_t caller_size = out->hdr.struct_size;
  std::memset(out, 0, sizeof(nvstx_fence_result_t));
  out->hdr.struct_size = sizeof(nvstx_fence_result_t) <= caller_size ? sizeof(nvstx_fence_result_t) : caller_size;
  out->hdr.struct_version = 1;
  out->outcome = outcome;
  out->tasks_synthesized = synthesized;
  out->quarantined_bytes = quarantined;
  if (synthesized > 0) {
    ctx.log.push(kLogError, NVSTX_VC_SHIM, msg::kFenceUnproven, "fence without proof: regions quarantined");
    return detail_fill(d, NVSTX_E_FENCE_UNPROVEN, NVSTX_VC_SHIM, msg::kFenceUnproven, "fence unproven");
  }
  return NVSTX_OK;
}

nvstx_status_t engine_close(Context &ctx, nvstx_handle_t h, nvstx_error_detail_t *d) {
  std::shared_ptr<Engine> eng;
  const HandleResult hr = ctx.engines.lookup(h, &eng);
  if (hr.status != NVSTX_OK) return from(d, hr);
  {
    std::lock_guard<std::mutex> lock(eng->mu);
    if (eng->closed) return fail(d, NVSTX_E_STALE_HANDLE, msg::kStaleHandle, "engine closed");
    if (eng->outstanding != 0) {
      ctx.log.push(kLogInfo, NVSTX_VC_SHIM, msg::kBusy, "engine_close refused: tasks outstanding");
      return fail(d, NVSTX_E_BUSY, msg::kBusy, "tasks outstanding");
    }
    eng->closed = true;
    backend().engine_close(*eng);  // task 2b-ii: the device context (DOCA); nothing outstanding here
    if (eng->efd >= 0) ::close(eng->efd);
    eng->efd = -1;
  }
  ctx.engines.destroy(h);
  {
    std::lock_guard<std::mutex> lock(eng->dev->mu);
    --eng->dev->engines;
  }
  return NVSTX_OK;
}

}  // namespace nvstx
