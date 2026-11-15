// Shim object model (part B1, plan N1-N5): context, device, region, engine, task; log ring; backend interface.
#pragma once
#include <atomic>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <vector>

#include "handles.hpp"
#include "nvstx_nvidia_shim.h"

namespace nvstx {

// ---------------------------------------------------------------- backend interface (vendor stand-in)
struct DeviceDesc {
  const char *name;
  uint32_t link_layer;
};

class Backend {
 public:
  virtual ~Backend() = default;
  // Task 2a: runs discovery once (DOCA backend) and returns its outcome; NVSTX_E_DEVICE_ERROR with a reason if the
  // vendor enumeration failed. Not noexcept: the API entry calls it inside its NVSTX_GUARD (INV-FFI-01).
  virtual nvstx_status_t discovery_status(const char **why) {
    *why = nullptr;
    return NVSTX_OK;
  }
  // PCI address of device i, or "" when unavailable (never guessed, §3.12).
  virtual const char *device_pci(uint32_t) const noexcept { return ""; }
  // Devices the vendor listed but discovery skipped (name failed to read or did not fit its field; plan D3).
  virtual uint32_t skipped_devices() const noexcept { return 0; }
  virtual uint32_t device_count() const noexcept = 0;
  virtual const DeviceDesc &device(uint32_t i) const noexcept = 0;
  // Fills one nvstx_engine_caps_t per engine kind 1..8 (in kind order).
  virtual void capabilities(uint32_t device_index, nvstx_engine_caps_t *out8) const noexcept = 0;
  virtual bool engine_implemented(uint32_t engine_kind) const noexcept = 0;
  // Task 2b-i: asynchronous execution (plan A1). `submit` hands one validated task to the device; a status other than
  // NVSTX_OK means the device never saw it. `progress` returns up to `cap` finished tasks, in the order the device
  // finished them (the null backend: submit order). Both run only from run_queue_locked, with `e.mu` held.
  virtual nvstx_status_t submit(struct Engine &e, struct Task &t) noexcept = 0;
  virtual uint32_t progress(struct Engine &e, struct Done *out, uint32_t cap) noexcept = 0;
  // Task 2b-ii: engine and region hooks (defaults: nothing to set up, as for the null backend).
  // engine_open runs before the engine's handle exists; a failure undoes everything and the open fails.
  virtual nvstx_status_t engine_open(struct Engine &) noexcept { return NVSTX_OK; }
  // engine_close runs once, with nothing outstanding. A backend that cannot prove its device is idle keeps its
  // device objects (they are never freed while the device may use them).
  virtual void engine_close(struct Engine &) noexcept {}
  // region_release runs at region_deregister, with the region already dead and idle. Not NVSTX_OK: the device may
  // still map the memory, so the region stays registered and pinned (quarantine) and the caller never frees it
  // (INV-FFI-06, INV-FFI-09).
  virtual nvstx_status_t region_release(struct Region &) noexcept { return NVSTX_OK; }
};

// One task the device has finished: NVSTX_OK with the bytes produced, or NVSTX_E_DATA_INTEGRITY (malformed input,
// EC inconsistency). The device is done with the memory either way.
struct Done {
  struct Task *task = nullptr;
  nvstx_status_t status = NVSTX_OK;
  uint64_t produced = 0;
  // Task 2b-ii: false when the device reported the task failed and the shim cannot prove it is done with the
  // memory (a real device's error completion while fence_proof is unqualified): the completion then carries no
  // QUIESCED and the task's regions stay pinned (INV-FFI-08). The null backend is always done.
  bool quiesced = true;
  // S0.9 task 3: the vendor's own code and component for the completion record (0 = the backend's defaults).
  int64_t vendor_code = 0;
  uint32_t vendor_component = 0;
};
Backend &backend() noexcept;  // backend_null.cpp in part B1

constexpr uint32_t kEngineKinds = 8;

// ---------------------------------------------------------------- log ring (§3.6 nvstx_log_record_t)
class LogRing {
 public:
  explicit LogRing(uint32_t capacity) : capacity_(capacity) {}
  void push(uint32_t level, uint32_t component, uint32_t message_id, const char *text) noexcept;
  uint32_t drain(nvstx_log_record_t *out, uint32_t cap) noexcept;

 private:
  std::mutex mu_;
  std::deque<nvstx_log_record_t> ring_;
  uint32_t capacity_;
  uint64_t next_seq_ = 1;
};
constexpr uint32_t kLogError = 3, kLogWarn = 4, kLogInfo = 6;

// ---------------------------------------------------------------- objects
// Completion flags for a task the device never saw.
constexpr uint32_t NVSTX_CF_CANCELLED_NOT_STARTED = NVSTX_CF_NOT_STARTED | NVSTX_CF_QUIESCED;

struct Device {
  uint32_t index;
  nvstx_handle_t handle{};
  std::mutex mu;          // guards the three fields below: close vs register/open are serialized
  uint32_t regions = 0;
  uint32_t engines = 0;
  bool closed = false;
};

struct Region {
  std::shared_ptr<Device> dev;
  uint8_t *addr;
  uint64_t len;
  uint32_t access;
  std::atomic<uint64_t> owner_tag;
  std::atomic<uint32_t> inflight{0};  // references held by accepted, unreaped tasks (and pinned unproven tasks)
  std::atomic<uint32_t> epoch{1};     // registration epoch: bumped by region_rekey
  void *backend_state = nullptr;      // task 2b-ii: the backend's per-region state (DOCA: its doca_mmap)
  Region(std::shared_ptr<Device> d, uint8_t *a, uint64_t l, uint32_t acc, uint64_t owner)
      : dev(std::move(d)), addr(a), len(l), access(acc), owner_tag(owner) {}
};

struct RangeRef {
  std::shared_ptr<Region> region;
  uint64_t offset = 0;
  uint64_t length = 0;
};

struct Engine;

// Lost: completion dropped (FAULT_INJECTION); Reaped: completion returned by poll, handle stale.
enum class TaskState : uint8_t { Queued, Ready, Lost, Reaped };

struct Task {
  std::weak_ptr<Engine> engine;
  nvstx_handle_t handle{};
  uint32_t op_kind;
  uint64_t correlation_id;
  // Part B3a: any number of ranges (DMA 1/1, EC encode k/m, EC decode k/popcount(target), DECOMPRESS 1/1). Each
  // range holds one in-flight reference on its region.
  std::vector<RangeRef> src, dst;
  nvstx_params_ec_t ec{};             // EC tasks (copied from the op at submit)
  nvstx_params_compress_t compress{};  // DECOMPRESS tasks
  // S0.9 task 3, CUOBJ_PULL/CUOBJ_PUSH: the token bytes (copied at submit: the caller's pointer is valid only for the
  // call), the remote start address the vendor call takes (descriptor base + remote_offset, validated) and length.
  std::string cuobj_token;
  uint64_t cuobj_remote = 0;
  uint64_t expected_bytes = 0;         // bytes_out a successful completion must report (INV-FFI-07)
  TaskState state = TaskState::Queued;
};

struct Engine {
  std::shared_ptr<Device> dev;
  uint32_t kind;
  uint32_t max_outstanding;
  nvstx_handle_t handle{};
  int efd = -1;
  std::mutex mu;                                  // guards everything below
  std::deque<std::shared_ptr<Task>> queued;       // accepted, not started
  std::deque<std::shared_ptr<Task>> in_device;    // task 2b-i: submitted to the backend, not yet finished
  std::deque<Task *> backend_fifo;                // task 2b-i: backend-private (null backend: its run queue)
  std::deque<nvstx_completion_t> ready;           // completed, not yet reaped
  std::vector<std::shared_ptr<Task>> ready_tasks; // tasks of `ready`, same order (released when reaped)
  std::vector<std::shared_ptr<Task>> lost;        // completion dropped by an injected fault
  // SEAM-10 INV-FFI-09: tasks a fence synthesized while the device may still hold them, kept for the engine's
  // lifetime. A late device completion is matched by Task address; were a quarantined Task freed, a new task could
  // reuse its address and take that completion (reported done while its own work is still in the device).
  std::vector<std::shared_ptr<Task>> fenced;
  std::vector<nvstx_completion_t> delayed;        // FAULT_INJECTION `delay`: visible from the next poll
  std::vector<std::shared_ptr<Task>> delayed_tasks;
  bool closed = false;
  uint32_t outstanding = 0;                       // accepted and not yet reaped (queued + ready + lost)
  std::atomic<bool> failed{false};                // engine-scope fail-stop
  uint64_t history[64] = {};                      // last 64 completion correlation ids (debug snapshot)
  uint32_t history_next = 0, history_count = 0;
  uint32_t fence_state = 0;                       // last fence outcome (NVSTX_FENCE_*), 0 = never fenced
  void *backend_state = nullptr;                  // task 2b-ii: the backend's per-engine state (DOCA: its context)
  // S0.9 task 3: why the backend refused engine_open (a static string, for the detail record), and its component.
  const char *open_why = nullptr;
  uint32_t open_component = NVSTX_VC_SHIM;
  // S0.9 task 3, CUOBJ_SERVER: the ABI 1.1 endpoint (validated at engine_open; zero for other engines).
  uint16_t endpoint_family = 0, endpoint_port = 0;
  uint8_t endpoint_addr[16] = {};
  // SEAM-10 INV-FFI-32: the tokens of this engine's outstanding cuObject tasks. A token enters when its task is
  // accepted and leaves only when that task's QUIESCED completion is reaped; a second task on it meanwhile is BUSY.
  std::set<std::string> cuobj_tokens;
};

struct Context {
  explicit Context(const nvstx_ctx_config_t &c);
  nvstx_ctx_config_t config;
  bool development_mode;
  HandleTable<Device> devices;
  HandleTable<Region> regions;
  HandleTable<Engine> engines;
  HandleTable<Task> tasks;
  LogRing log;
  std::mutex dev_open_mu;
  std::vector<bool> device_open;  // one open handle per device
};

// The single process context (one per process, §3.2 step 5). Returns null when no context exists.
std::shared_ptr<Context> current_context() noexcept;
void set_current_context(std::shared_ptr<Context> c) noexcept;

// debug_snapshot.cpp
nvstx_status_t write_debug_snapshot(Context &ctx, uint8_t *out, uint32_t cap, uint32_t *len,
                                    nvstx_error_detail_t *d);

}  // namespace nvstx
