// The real CUOBJ_SERVER engine over libcuobjserver.so.2 (see backend_cuobj.hpp). Vendor API: cuObjServer v2.0.0
// (vendor/nvidia/docs/.../cuObjServer-api/index.md; header cuobjserver.h of libcuobjserver-dev 2.0.0.109, digest
// pinned in vendor-pins.toml).
//
// Mapping (SEAM-10 §3.7 CUOBJ_SERVER row):
//   CUOBJ_PULL (client -> server, PUT/upload-part) = handlePutObject: RDMA READ of the client's window into the local
//              ranges.
//   CUOBJ_PUSH (server -> client, GET/range)        = handleGetObject: RDMA WRITE of the local ranges into the client's
//              window.
// One cuObjServer and one channel per engine (the engine lock serializes every use of the channel, as the API asks:
// "same channel cannot be used in multiple threads concurrently"). Each task registers its local ranges (one buffer,
// or a scatter-gather list of up to ten entries) at submit, submits asynchronously with the task as async_handle, and
// deregisters them only after the vendor's completion event for it (deRegisterBuffer: "complete all synchronous and
// asynchronous I/O using the buffer before deregistering it").
//
// Qualify in M0 (not asserted here): the vendor's per-call limits for 2.0.0.109 (pins: 1 GiB, 10 SGEs); whether a
// multi-entry task is one work request or several and whether a submit that returns -EIO can have posted part of
// them; per-task registration cost; that the endpoint address names the opened device; fence proof. Until then the
// rules below fail closed.
#include "backend_cuobj.hpp"

#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/types.h>

#include <cuobjserver.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <new>
#include <string>
#include <vector>

#include "cuobj.hpp"

namespace nvstx {
namespace cuobj_backend {
namespace {

// poll() caps max_events at 16 (cuObjServer API §1.5.5.1).
constexpr int kPollBatch = 16;
constexpr uint16_t kNoChannel = static_cast<uint16_t>(INVALID_CHANNEL_ID);

struct CuobjTask {
  Task *task = nullptr;
  struct rdma_buffer *buf = nullptr;
  // A Done without QUIESCED already went out for this task (its submit failed in a way that may have reached the
  // device). Its later vendor event releases nothing, and the object is never freed, so its address (the async
  // handle) can never be taken by another task.
  bool reported = false;
};

struct CuobjEngine {
  cuObjServer *srv = nullptr;
  uint16_t channel = kNoChannel;
  std::vector<CuobjTask *> live;  // submitted to the vendor, completion event not yet seen
  std::vector<Done> pending;      // decided at submit, returned by the next progress (capacity reserved at open)
};

CuobjEngine *state(Engine &e) noexcept { return static_cast<CuobjEngine *>(e.backend_state); }

// A non-success work-completion status: remote-side failures (the client's descriptor, rkey or QP) are REMOTE_ERROR,
// everything else DEVICE_ERROR (SEAM-10 §3.5 status table).
nvstx_status_t completion_status(ssize_t wc) noexcept {
  switch (wc) {
    case IBV_WC_REM_INV_REQ_ERR:
    case IBV_WC_REM_ACCESS_ERR:
    case IBV_WC_REM_OP_ERR:
    case IBV_WC_RETRY_EXC_ERR:
    case IBV_WC_RNR_RETRY_EXC_ERR:
    case IBV_WC_REM_INV_RD_REQ_ERR:
    case IBV_WC_REM_ABORT_ERR:
      return NVSTX_E_REMOTE_ERROR;
    default:
      return NVSTX_E_DEVICE_ERROR;
  }
}

// Deregisters a buffer the vendor has finished with. False if the library threw: the registration may persist.
bool deregister(CuobjEngine *ce, struct rdma_buffer *buf) noexcept {
  try {
    ce->srv->deRegisterBuffer(buf);
    return true;
  } catch (...) {
    return false;
  }
}

void destroy_server(CuobjEngine *ce) noexcept {
  if (ce->srv != nullptr && ce->channel != kNoChannel) {
    try {
      ce->srv->freeChannelId(ce->channel);
    } catch (...) {
    }
  }
  delete ce->srv;  // ~cuObjServer closes the RDMA session (destructors do not throw)
  ce->srv = nullptr;
}

}  // namespace

nvstx_status_t engine_open(Engine &e) noexcept {
  e.open_component = NVSTX_VC_CUOBJ;
  // The endpoint was validated at engine_open (cuobj::endpoint_valid); IPV4 uses bytes 0..3.
  char ip[INET6_ADDRSTRLEN] = {};
  const int af = e.endpoint_family == NVSTX_ENDPOINT_IPV4 ? AF_INET : AF_INET6;
  if (::inet_ntop(af, e.endpoint_addr, ip, sizeof ip) == nullptr) {
    e.open_why = "cuObject endpoint address not printable";
    return NVSTX_E_INVALID_ARGUMENT;
  }
  auto *ce = new (std::nothrow) CuobjEngine;
  if (ce == nullptr) return NVSTX_E_NO_MEMORY;
  nvstx_status_t st = NVSTX_OK;
  try {
    ce->live.reserve(e.max_outstanding);
    ce->pending.reserve(e.max_outstanding);  // one Done per task at most: push_back never reallocates in submit
    // cuObjServer(ip, port, CUOBJ_PROTO_RDMA_DC_V1): a failed session start does not fail construction; the API asks
    // to check isConnected() (cuObjServer API §1.4).
    ce->srv = new cuObjServer(ip, e.endpoint_port, CUOBJ_PROTO_RDMA_DC_V1);
    if (!ce->srv->isConnected()) {
      e.open_why = "cuObjServer not connected at the endpoint (isConnected() false)";
      st = NVSTX_E_DEVICE_ERROR;
    } else {
      ce->channel = ce->srv->allocateChannelId();
      if (ce->channel == kNoChannel) {
        e.open_why = "cuObjServer has no free channel (allocateChannelId)";
        st = NVSTX_E_RESOURCE_EXHAUSTED;
      }
    }
  } catch (const std::bad_alloc &) {
    st = NVSTX_E_NO_MEMORY;
  } catch (...) {
    e.open_why = "cuObjServer threw at engine open";
    st = NVSTX_E_DEVICE_ERROR;
  }
  if (st != NVSTX_OK) {
    destroy_server(ce);
    delete ce;
    return st;
  }
  e.backend_state = ce;
  return NVSTX_OK;
}

void engine_close(Engine &e) noexcept {
  CuobjEngine *ce = state(e);
  if (ce == nullptr) return;
  // Completion events that arrived after a fence quarantined their tasks: their buffers can go now. Bounded: the
  // shim never waits for the device (deadlines live in Rust).
  Done sink[kPollBatch];
  for (int i = 0; i < 64 && !ce->live.empty(); ++i)
    if (progress(e, sink, kPollBatch) == 0) break;
  e.backend_state = nullptr;
  // A task still in the device keeps the server, its channel and its buffers: never freed while the device may use
  // them (SEAM-10 INV-FFI-06, INV-FFI-09). The engine handle still closes.
  if (!ce->live.empty()) return;
  destroy_server(ce);
  delete ce;
}

nvstx_status_t submit(Engine &e, Task &t) noexcept {
  CuobjEngine *ce = state(e);
  if (ce == nullptr) return NVSTX_E_INTERNAL;
  const bool push = t.op_kind == NVSTX_OP_CUOBJ_PUSH;
  if (!push && t.op_kind != NVSTX_OP_CUOBJ_PULL) return NVSTX_E_UNSUPPORTED;
  const std::vector<RangeRef> &local = push ? t.src : t.dst;
  // SEAM-10 INV-FFI-20: validated at submit (engine.cpp); checked again before the vendor sees the task.
  if (local.empty() || local.size() > cuobj::kMaxSge || t.expected_bytes > cuobj::kMaxCallBytes ||
      ce->pending.size() >= ce->pending.capacity())
    return NVSTX_E_INTERNAL;
  auto *ct = new (std::nothrow) CuobjTask;
  if (ct == nullptr) return NVSTX_E_NO_MEMORY;
  ct->task = &t;
  // Everything that allocates happens before the vendor call: after it, only noexcept steps remain.
  nvstx_status_t st = NVSTX_OK;
  std::string descr;
  try {
    descr = t.cuobj_token;
    if (local.size() == 1) {
      ct->buf = ce->srv->registerBuffer(local[0].region->addr + local[0].offset, static_cast<size_t>(local[0].length));
    } else {
      std::vector<cuObjScatterGatherEntry_t> sg;
      sg.reserve(local.size());
      for (const RangeRef &r : local) sg.push_back({r.region->addr + r.offset, static_cast<size_t>(r.length)});
      ct->buf = ce->srv->registerBuffer(sg);
    }
    if (ct->buf == nullptr) st = NVSTX_E_DEVICE_ERROR;
    if (st == NVSTX_OK) ce->live.push_back(ct);  // reserved at open; may still throw if the engine was resized
  } catch (const std::bad_alloc &) {
    st = NVSTX_E_NO_MEMORY;
  } catch (...) {
    st = NVSTX_E_DEVICE_ERROR;
  }
  if (st != NVSTX_OK) {
    // Nothing was submitted: the device never saw the task.
    if (ct->buf != nullptr) (void)deregister(ce, ct->buf);
    delete ct;
    return st;
  }
  ssize_t rc = 0;
  bool threw = false;
  try {
    const std::string key("nvstx");  // the vendor logs it; never an object key
    // The async overload: (key, buf, remote_buf_start, size, rdma_descr, channel, local_offset, status, async_handle).
    // local_offset is 0: each task registers exactly its own ranges. status is for synchronous calls only.
    rc = push ? ce->srv->handleGetObject(key, ct->buf, t.cuobj_remote, static_cast<size_t>(t.expected_bytes), descr,
                                         ce->channel, static_cast<uint64_t>(0), static_cast<ibv_wc_status *>(nullptr),
                                         static_cast<void *>(ct))
              : ce->srv->handlePutObject(key, ct->buf, t.cuobj_remote, static_cast<size_t>(t.expected_bytes), descr,
                                         ce->channel, static_cast<uint64_t>(0), static_cast<ibv_wc_status *>(nullptr),
                                         static_cast<void *>(ct));
  } catch (...) {
    threw = true;
  }
  if (!threw && rc >= 0) return NVSTX_OK;  // submitted: the completion comes from poll() (a positive rc included)
  if (!threw && rc == -EPROTO) {
    // The vendor refused the descriptor before submitting anything ("malformed or prefix does not match the server's
    // protocol"): the device never saw the task, so its buffer can go and the refusal is QUIESCED.
    ce->live.pop_back();
    (void)deregister(ce, ct->buf);
    delete ct;
    return NVSTX_E_REMOTE_ERROR;
  }
  // -EIO (or a throw) covers pre-submission validation and a failed submission alike (cuObjServer API §1.5.4), so
  // whether any work request reached the NIC is unknown: no proof the device is done. The task is reported failed
  // without QUIESCED (its regions stay pinned, SEAM-10 INV-FFI-08) and its buffer stays registered.
  ct->reported = true;
  Done d;
  d.task = &t;
  d.status = NVSTX_E_DEVICE_ERROR;
  d.produced = 0;
  d.quiesced = false;
  d.vendor_code = threw ? 0 : static_cast<int64_t>(rc);
  d.vendor_component = NVSTX_VC_CUOBJ;
  ce->pending.push_back(d);  // capacity reserved at open and checked above: does not allocate
  return NVSTX_OK;
}

uint32_t progress(Engine &e, Done *out, uint32_t cap) noexcept {
  CuobjEngine *ce = state(e);
  if (ce == nullptr) return 0;
  uint32_t n = 0;
  while (n < cap && !ce->pending.empty()) {
    out[n++] = ce->pending.front();
    ce->pending.erase(ce->pending.begin());
  }
  if (n == cap || ce->live.empty()) return n;
  cuObjAsyncEvent_t ev[kPollBatch];
  std::memset(ev, 0, sizeof ev);  // an entry the vendor filled has a non-null async_handle
  const int want = static_cast<int>(std::min<uint32_t>(cap - n, kPollBatch));
  int rc = 0;
  try {
    rc = ce->srv->poll(ev, want, ce->channel);
  } catch (...) {
    rc = -ENODEV;
  }
  int filled = 0;
  if (rc >= 0) {
    filled = std::min(rc, want);
  } else if (rc == -EIO) {
    // "If poll() returns -EIO because a completion has non-success status, completion status is still filled for
    // the completions processed before the error return" (cuObjServer API §1.5.5.1): the count is not returned, so
    // the zeroed array is scanned. A failed task the vendor did not report stays in the device until a fence.
    filled = want;
  } else {
    // -ENODEV (no RDMA device), -EINVAL (channel invalid): the engine cannot complete anything more. Fail-stop it:
    // its tasks stay in the device until a fence synthesizes FENCE_UNPROVEN for them (INV-FFI-08).
    e.failed.store(true, std::memory_order_release);
    return n;
  }
  for (int i = 0; i < filled && n < cap; ++i) {
    void *h = ev[i].async_handle;
    if (h == nullptr) continue;
    // Matched against this engine's own submissions before anything is dereferenced: an unknown handle is ignored.
    auto it = std::find(ce->live.begin(), ce->live.end(), static_cast<CuobjTask *>(h));
    if (it == ce->live.end()) continue;
    CuobjTask *ct = *it;
    ce->live.erase(it);
    if (ct->reported) continue;  // its Done went out at submit; it is never freed (see CuobjTask::reported)
    Done &d = out[n++];
    d = Done{};
    d.task = ct->task;
    d.vendor_component = NVSTX_VC_CUOBJ;
    if (ev[i].status == static_cast<ssize_t>(IBV_WC_SUCCESS)) {
      // The vendor's completion event for this task: the transfer is done and the device no longer uses the buffer.
      // bytes_out is the task length (the event carries no byte count; INV-FFI-07 checks it against expected).
      if (deregister(ce, ct->buf)) {
        d.status = NVSTX_OK;
        d.produced = ct->task->expected_bytes;
        d.quiesced = true;
        delete ct;
      } else {
        d.status = NVSTX_E_DEVICE_ERROR;  // the registration may persist: no proof the memory is released
        d.quiesced = false;
      }
    } else {
      // An error completion. SEAM-10 S30 / INV-FFI-08: a vendor error completion is QUIESCED only with
      // vendor-documented fence proof, and CUOBJ_SERVER's fence_proof is qualify-in-M0 (vendor-pins.toml): the
      // regions stay pinned and the buffer stays registered.
      d.status = completion_status(ev[i].status);
      d.vendor_code = static_cast<int64_t>(ev[i].status);
      d.quiesced = false;
    }
  }
  return n;
}

}  // namespace cuobj_backend
}  // namespace nvstx
