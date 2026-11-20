// ABI v1.0 function table and the single exported symbol (SEAM-10 §3.2-§3.12).
//
// WP-M0-09 task 1 part B1: contexts, devices, regions, DMA engines, tasks and completions over the null backend;
// log_drain over a bounded ring; debug_snapshot. Still NVSTX_E_UNSUPPORTED ("not implemented in this build"):
// region_export, key_create/key_destroy (AES-GCM, part B2) and peer_load/peer_unload (NIXL, task 4). Every build is a
// NULL_BACKEND build, which production admission rejects (SEAM-10 §3.2 step 4, §3.19; CT-FFI-25).
#include <sys/eventfd.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <memory>
#include <vector>

#include "api_internal.hpp"
#include "cuobj.hpp"
#include "engine.hpp"
#include "fault.hpp"
#include "guard.hpp"
#include "handles.hpp"
#include "messages.hpp"
#include "nvstx_nvidia_shim.h"
#include "objects.hpp"
#if defined(NVSTX_UCX_PROCESS_PINS) && NVSTX_UCX_PROCESS_PINS
#include "process_pins.hpp"
#endif

#ifndef NVSTX_BUILD_FLAGS
#error "NVSTX_BUILD_FLAGS must be defined by the build (CMakeLists.txt)"
#endif
#ifndef NVSTX_TREE_DIGEST_HEX
#define NVSTX_TREE_DIGEST_HEX ""
#endif
#ifndef NVSTX_VENDOR_PINS_DIGEST_HEX
#define NVSTX_VENDOR_PINS_DIGEST_HEX ""
#endif
#ifndef NVSTX_VENDOR_PROFILE
#define NVSTX_VENDOR_PROFILE "null"
#endif

namespace nvstx {
namespace {

constexpr uint32_t kHardLimit = kMaxSlots;

// One context per process (SEAM-10 §3.2 step 5): a table of capacity 1. Teardown clears the current context.
HandleTable<Context> &context_table() {
  static HandleTable<Context> table(NVSTX_HK_CTX, 1);
  return table;
}

const char *handle_message(uint32_t id) noexcept {
  switch (id) {
    case msg::kNullHandle: return "null handle";
    case msg::kWrongHandleKind: return "wrong handle kind";
    case msg::kStaleHandle: return "stale handle";
    case msg::kHandleCapacityRetired: return "handle table full (retired slots reduce capacity)";
    case msg::kHandleTableFull: return "handle table full";
    default: return "handle error";
  }
}

nvstx_status_t from(nvstx_error_detail_t *d, HandleResult r) noexcept {
  if (r.status == NVSTX_OK) return NVSTX_OK;
  return detail_fill(d, r.status, NVSTX_VC_SHIM, r.message_id, handle_message(r.message_id));
}

nvstx_status_t fail(nvstx_error_detail_t *d, nvstx_status_t st, uint32_t id, const char *text) noexcept {
  return detail_fill(d, st, NVSTX_VC_SHIM, id, text);
}

// §3.3: struct_size >= the size the ABI minor defined; unknown required_flags -> ABI_MISMATCH (never stripped).
nvstx_status_t check_header(const nvstx_hdr_t *h, uint32_t min_size, uint64_t known_required,
                            nvstx_error_detail_t *d) noexcept {
  if (h == nullptr) return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kNullArgument, "null struct");
  if (h->struct_size < min_size) return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kBadStructSize, "struct_size too small");
  // SEAM-10 INV-FFI-26: an unknown required flag is rejected, never stripped.
  if ((h->required_flags & ~known_required) != 0)
    return fail(d, NVSTX_E_ABI_MISMATCH, msg::kUnknownRequiredFlag, "unknown required flag");
  return NVSTX_OK;
}

// §3.11: after a context fail-stop only teardown and diagnostics are accepted.
nvstx_status_t failed_context(nvstx_error_detail_t *d) noexcept {
  return fail(d, NVSTX_E_INTERNAL, msg::kContextFailed, "context fail-stopped");
}

nvstx_status_t not_implemented(nvstx_error_detail_t *d) noexcept {
  return fail(d, NVSTX_E_UNSUPPORTED, msg::kNotImplemented, "not implemented in this build");
}

nvstx_status_t no_context(nvstx_error_detail_t *d) noexcept {
  return fail(d, NVSTX_E_STALE_HANDLE, msg::kStaleHandle, "no context");
}

void hex_to_bytes(const char *hex, uint8_t *out, size_t n) noexcept {
  std::memset(out, 0, n);
  auto nib = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  for (size_t i = 0; i < n && hex[2 * i] != '\0' && hex[2 * i + 1] != '\0'; ++i) {
    const int hi = nib(hex[2 * i]), lo = nib(hex[2 * i + 1]);
    if (hi < 0 || lo < 0) break;
    out[i] = static_cast<uint8_t>((hi << 4) | lo);
  }
}

void copy_str(char *dst, size_t cap, const char *src) noexcept {
  std::memset(dst, 0, cap);
  size_t n = std::strlen(src);
  if (n > cap - 1) n = cap - 1;
  std::memcpy(dst, src, n);
}

bool name_is_terminated(const nvstx_name_t &n) noexcept { return std::memchr(n.name, '\0', sizeof n.name) != nullptr; }

// Resolves a handle of the current context's table T.
template <class T>
nvstx_status_t resolve(HandleTable<T> Context::*table, nvstx_handle_t h, std::shared_ptr<Context> *ctx,
                       std::shared_ptr<T> *out, nvstx_error_detail_t *d) {
  *ctx = current_context();
  if (!*ctx) return no_context(d);
  return from(d, ((**ctx).*table).lookup(h, out));
}

// Engine-scope calls: an exception other than bad_alloc fail-stops this engine only (plan N4 amendment).
template <class F>
nvstx_status_t engine_call(nvstx_error_detail_t *d, nvstx_handle_t h, F &&body) noexcept {
  return guard(d, FailScope::Engine, [&]() -> nvstx_status_t {
    std::shared_ptr<Context> ctx;
    std::shared_ptr<Engine> eng;
    const nvstx_status_t st = resolve(&Context::engines, h, &ctx, &eng, d);
    if (st != NVSTX_OK) return st;
    try {
      return body(*ctx, eng);
    } catch (const std::bad_alloc &) {
      throw;
    } catch (...) {
      eng->failed.store(true, std::memory_order_release);
      ctx->log.push(kLogError, NVSTX_VC_SHIM, msg::kEngineFailed, "exception in engine call: engine fail-stopped");
      throw;
    }
  });
}

}  // namespace

extern "C" {

// ---------------------------------------------------------------- build info and context

static nvstx_status_t api_build_info(nvstx_build_info_t *out, nvstx_error_detail_t *d) noexcept {
  return guard(d, FailScope::None, [&]() -> nvstx_status_t {
    nvstx_status_t st = check_header(out ? &out->hdr : nullptr, sizeof(nvstx_build_info_t), 0, d);
    if (st != NVSTX_OK) return st;
    nvstx_build_info_t b;
    std::memset(&b, 0, sizeof b);
    b.hdr.struct_size = sizeof b;
    b.hdr.struct_version = 1;
    b.abi_major = NVSTX_SHIM_ABI_MAJOR;
    b.abi_minor = NVSTX_SHIM_ABI_MINOR;
    b.build_flags = NVSTX_BUILD_FLAGS;
    hex_to_bytes(NVSTX_TREE_DIGEST_HEX, b.tree_digest, sizeof b.tree_digest);
    hex_to_bytes(NVSTX_VENDOR_PINS_DIGEST_HEX, b.vendor_pins_digest, sizeof b.vendor_pins_digest);
    copy_str(b.seam_version, sizeof b.seam_version, NVSTX_SHIM_SEAM_VERSION);
    copy_str(b.vendor_profile, sizeof b.vendor_profile, NVSTX_VENDOR_PROFILE);
#ifdef __VERSION__
    copy_str(b.compiler, sizeof b.compiler, __VERSION__);
#endif
    std::memcpy(out, &b, sizeof b);
    return NVSTX_OK;
  });
}

static nvstx_status_t api_ctx_create(const nvstx_ctx_config_t *cfg, nvstx_handle_t *out_ctx,
                                     nvstx_error_detail_t *d) noexcept {
  return guard(d, FailScope::Context, [&]() -> nvstx_status_t {
    if (context_failed()) return failed_context(d);
    nvstx_status_t st = check_header(cfg ? &cfg->hdr : nullptr, sizeof(nvstx_ctx_config_t), 0, d);
    if (st != NVSTX_OK) return st;
    if (out_ctx == nullptr) return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kNullArgument, "null out_ctx");
    if (cfg->reserved != 0) return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kReservedNonZero, "reserved field non-zero");
    if ((cfg->flags & ~NVSTX_CTX_DEVELOPMENT_MODE) != 0)
      return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kReservedNonZero, "unknown context flag");
    const uint32_t limits[] = {cfg->max_devices, cfg->max_regions, cfg->max_engines,
                               cfg->max_keys,    cfg->max_peers,   cfg->log_ring_entries};
    for (uint32_t v : limits)
      if (v == 0 || v > kHardLimit)
        return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kConfigLimit, "configuration limit out of range");
    // Design §2.4 option (a): the fault plan is read here, in FAULT_INJECTION builds only; an invalid plan fails closed.
    if (!fault::load_plan_from_environment())
      return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInjectedFault, "invalid NVSTX_FAULT_PLAN");
#if defined(NVSTX_UCX_PROCESS_PINS) && NVSTX_UCX_PROCESS_PINS
    // SEAM-10 INV-FFI-12: a build that links UCX/NIXL runs only under the vendor-pins.toml process_env pins (S0.9
    // task 4, XO rulings (a), (b)): the environment, no ucx.conf UCX would read, and no UCX signal handler or libc
    // hook already in place. Read-only: the shim never sets an environment variable or a handler itself.
    {
      const pins::Verdict pv = pins::verify_at_ctx_create();
      if (!pv.ok) return fail(d, NVSTX_E_NOT_QUALIFIED, msg::kProcessPins, pv.text);
    }
#endif
    auto ctx = std::make_shared<Context>(*cfg);
    const HandleResult r = context_table().create(ctx, out_ctx);
    if (r.status == NVSTX_E_RESOURCE_EXHAUSTED && r.message_id == msg::kHandleTableFull)
      return fail(d, r.status, msg::kOneContextPerProcess, "one context per process");
    if (r.status != NVSTX_OK) return from(d, r);
    set_current_context(std::move(ctx));
    return NVSTX_OK;
  });
}

static nvstx_status_t api_ctx_destroy(nvstx_handle_t ctx_h, nvstx_error_detail_t *d) noexcept {
  return guard(d, FailScope::Context, [&]() -> nvstx_status_t {
    std::shared_ptr<Context> ctx;
    HandleResult r = context_table().lookup(ctx_h, &ctx);
    if (r.status != NVSTX_OK) return from(d, r);
    {
      // §3.4 destroy precondition: no open device. Teardown stays possible after a fail-stop.
      std::lock_guard<std::mutex> lock(ctx->dev_open_mu);
      for (bool open : ctx->device_open)
        if (open) return fail(d, NVSTX_E_BUSY, msg::kBusy, "devices open");
    }
    r = context_table().destroy(ctx_h);
    if (r.status != NVSTX_OK) return from(d, r);
    set_current_context(nullptr);
    fault::clear_plan();
    return NVSTX_OK;
  });
}

// ---------------------------------------------------------------- devices (§3.12)

static nvstx_status_t api_dev_enumerate(nvstx_handle_t ctx_h, const nvstx_name_t *allow, uint32_t n_allow,
                                        nvstx_dev_info_t *out, uint32_t cap, uint32_t *n_out,
                                        nvstx_error_detail_t *d) noexcept {
  return guard(d, FailScope::None, [&]() -> nvstx_status_t {
    std::shared_ptr<Context> ctx;
    const HandleResult r = context_table().lookup(ctx_h, &ctx);
    if (r.status != NVSTX_OK) return from(d, r);
    if (context_failed()) return failed_context(d);
    if (n_out == nullptr || (cap > 0 && out == nullptr) || (n_allow > 0 && allow == nullptr))
      return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kNullArgument, "null argument");
    for (uint32_t i = 0; i < n_allow; ++i)
      if (!name_is_terminated(allow[i])) return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInvalidOp, "name not terminated");
    // Task 2a: the vendor enumeration runs once; its failure is reported, never an empty success.
    const char *why = nullptr;
    const nvstx_status_t ds = backend().discovery_status(&why);
    if (ds != NVSTX_OK) return fail(d, ds, msg::kDiscoveryFailed, why != nullptr ? why : "device discovery failed");
    if (backend().skipped_devices() > 0)
      ctx->log.push(kLogWarn, NVSTX_VC_SHIM, msg::kDeviceSkipped, "vendor device skipped: name unreadable or too long");
    // Discovery runs over the configured allowlist only (INV-FFI-14): an empty allowlist discovers nothing.
    std::vector<uint32_t> found;
    for (uint32_t i = 0; i < backend().device_count(); ++i)
      for (uint32_t a = 0; a < n_allow; ++a)
        if (std::strcmp(allow[a].name, backend().device(i).name) == 0) {
          found.push_back(i);
          break;
        }
    *n_out = static_cast<uint32_t>(found.size());
    if (cap < found.size()) return fail(d, NVSTX_E_LIMIT_EXCEEDED, msg::kBufferTooSmall, "capacity below device count");
    for (size_t k = 0; k < found.size(); ++k) {
      nvstx_dev_info_t &info = out[k];
      std::memset(&info, 0, sizeof info);
      info.hdr.struct_size = sizeof info;
      info.hdr.struct_version = 1;
      copy_str(info.name, sizeof info.name, backend().device(found[k]).name);
      copy_str(info.pci_bdf, sizeof info.pci_bdf, backend().device_pci(found[k]));  // "" when unavailable
      // fw_version, psid, part_number stay empty: no vendor query (null backend; DOCA 3.5.0098 doca_dev.h), never
      // guessed (§3.12).
      info.link_layer = backend().device(found[k]).link_layer;
    }
    return NVSTX_OK;
  });
}

static nvstx_status_t api_dev_open(nvstx_handle_t ctx_h, const nvstx_name_t *name, uint64_t flags,
                                   nvstx_handle_t *out_dev, nvstx_error_detail_t *d) noexcept {
  return guard(d, FailScope::Context, [&]() -> nvstx_status_t {
    std::shared_ptr<Context> ctx;
    const HandleResult r = context_table().lookup(ctx_h, &ctx);
    if (r.status != NVSTX_OK) return from(d, r);
    if (context_failed()) return failed_context(d);
    if (name == nullptr || out_dev == nullptr) return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kNullArgument, "null argument");
    if (flags != 0) return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kReservedNonZero, "no device flags in v1.0");
    if (!name_is_terminated(*name)) return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInvalidOp, "name not terminated");
    fault::throw_if_requested(fault::hit(fault::Point::DevOpen));
    const char *why = nullptr;
    const nvstx_status_t ds = backend().discovery_status(&why);
    if (ds != NVSTX_OK) return fail(d, ds, msg::kDiscoveryFailed, why != nullptr ? why : "device discovery failed");
    // Task 2a: on the DOCA backend dev_open binds the discovered device only; it never calls doca_dev_open (F44).
    uint32_t index = backend().device_count();
    for (uint32_t i = 0; i < backend().device_count(); ++i)
      if (std::strcmp(name->name, backend().device(i).name) == 0) index = i;
    if (index == backend().device_count())
      return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kNoSuchDevice, "no such device");
    std::lock_guard<std::mutex> lock(ctx->dev_open_mu);
    // Task 2a: the context sized its table at ctx_create, before a lazily discovering backend (DOCA) had found its
    // devices; grow it now, under the lock, so index is always in range.
    if (ctx->device_open.size() < backend().device_count()) ctx->device_open.resize(backend().device_count(), false);
    if (index >= ctx->device_open.size()) return fail(d, NVSTX_E_INTERNAL, msg::kNoSuchDevice, "device table");
    if (ctx->device_open[index]) return fail(d, NVSTX_E_BUSY, msg::kBusy, "device already open");
    auto dev = std::make_shared<Device>();
    dev->index = index;
    const HandleResult c = ctx->devices.create(dev, out_dev);
    if (c.status != NVSTX_OK) return from(d, c);
    dev->handle = *out_dev;
    ctx->device_open[index] = true;
    return NVSTX_OK;
  });
}

static nvstx_status_t api_dev_capabilities(nvstx_handle_t dev_h, nvstx_engine_caps_t *out, uint32_t cap,
                                           uint32_t *n_out, nvstx_error_detail_t *d) noexcept {
  return guard(d, FailScope::None, [&]() -> nvstx_status_t {
    std::shared_ptr<Context> ctx;
    std::shared_ptr<Device> dev;
    const nvstx_status_t st = resolve(&Context::devices, dev_h, &ctx, &dev, d);
    if (st != NVSTX_OK) return st;
    if (context_failed()) return failed_context(d);
    if (n_out == nullptr || (cap > 0 && out == nullptr))
      return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kNullArgument, "null output");
    *n_out = kEngineKinds;
    if (cap < kEngineKinds) return fail(d, NVSTX_E_LIMIT_EXCEEDED, msg::kBufferTooSmall, "capacity below engine count");
    backend().capabilities(dev->index, out);
    return NVSTX_OK;
  });
}

static nvstx_status_t api_dev_counters(nvstx_handle_t dev_h, nvstx_counter_t *out, uint32_t cap, uint32_t *n_out,
                                       nvstx_error_detail_t *d) noexcept {
  return guard(d, FailScope::None, [&]() -> nvstx_status_t {
    std::shared_ptr<Context> ctx;
    std::shared_ptr<Device> dev;
    const nvstx_status_t st = resolve(&Context::devices, dev_h, &ctx, &dev, d);
    if (st != NVSTX_OK) return st;
    if (context_failed()) return failed_context(d);
    if (n_out == nullptr || (cap > 0 && out == nullptr))
      return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kNullArgument, "null output");
    *n_out = 0;  // SEAM-10 INV-FFI-28: the null device exposes no counters; absent, never reported as zero
    return NVSTX_OK;
  });
}

static nvstx_status_t api_dev_fence(nvstx_handle_t dev_h, nvstx_fence_result_t *out, nvstx_error_detail_t *d) noexcept {
  return guard(d, FailScope::None, [&]() -> nvstx_status_t {
    std::shared_ptr<Context> ctx;
    std::shared_ptr<Device> dev;
    const nvstx_status_t st = resolve(&Context::devices, dev_h, &ctx, &dev, d);
    if (st != NVSTX_OK) return st;
    if (out == nullptr || out->hdr.struct_size < sizeof(nvstx_fence_result_t))
      return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kBadStructSize, "fence result too small");
    std::vector<nvstx_handle_t> hs;
    ctx->engines.for_each([&](nvstx_handle_t h, const Engine &e) {
      if (e.dev.get() == dev.get()) hs.push_back(h);
    });
    uint32_t synthesized = 0;
    uint64_t quarantined = 0;
    for (nvstx_handle_t h : hs) {
      std::shared_ptr<Engine> e;
      if (ctx->engines.lookup(h, &e).status != NVSTX_OK) continue;  // closed meanwhile: nothing to fence
      nvstx_fence_result_t one;
      std::memset(&one, 0, sizeof one);
      one.hdr.struct_size = sizeof one;
      try {
        (void)engine_fence(*ctx, *e, NVSTX_FENCE_MODE_DRAIN, &one, nullptr);
      } catch (const std::bad_alloc &) {
        throw;
      } catch (...) {
        e->failed.store(true, std::memory_order_release);  // same engine-scope rule as engine_fence (plan N4)
        throw;
      }
      synthesized += one.tasks_synthesized;
      quarantined += one.quarantined_bytes;
    }
    std::memset(out, 0, sizeof *out);
    out->hdr.struct_size = sizeof *out;
    out->hdr.struct_version = 1;
    out->outcome = synthesized > 0 ? NVSTX_FENCE_UNPROVEN : NVSTX_FENCE_FENCED;
    out->tasks_synthesized = synthesized;
    out->quarantined_bytes = quarantined;
    if (synthesized > 0) return fail(d, NVSTX_E_FENCE_UNPROVEN, msg::kFenceUnproven, "fence unproven");
    return NVSTX_OK;
  });
}

static nvstx_status_t api_dev_close(nvstx_handle_t dev_h, nvstx_error_detail_t *d) noexcept {
  return guard(d, FailScope::None, [&]() -> nvstx_status_t {
    std::shared_ptr<Context> ctx;
    std::shared_ptr<Device> dev;
    const nvstx_status_t st = resolve(&Context::devices, dev_h, &ctx, &dev, d);
    if (st != NVSTX_OK) return st;
    {
      std::lock_guard<std::mutex> lock(dev->mu);
      if (dev->closed) return fail(d, NVSTX_E_STALE_HANDLE, msg::kStaleHandle, "device closed");
      if (dev->regions != 0 || dev->engines != 0) {
        ctx->log.push(kLogInfo, NVSTX_VC_SHIM, msg::kBusy, "dev_close refused: regions or engines open");
        return fail(d, NVSTX_E_BUSY, msg::kBusy, "regions or engines open");
      }
      dev->closed = true;
    }
    ctx->devices.destroy(dev_h);
    std::lock_guard<std::mutex> lock(ctx->dev_open_mu);
    ctx->device_open[dev->index] = false;
    return NVSTX_OK;
  });
}

// ---------------------------------------------------------------- regions (§3.9)

static nvstx_status_t api_region_register(nvstx_handle_t dev_h, void *addr, uint64_t len, uint32_t access,
                                          uint64_t owner_tag, nvstx_handle_t *out_region,
                                          nvstx_error_detail_t *d) noexcept {
  return guard(d, FailScope::Context, [&]() -> nvstx_status_t {
    std::shared_ptr<Context> ctx;
    std::shared_ptr<Device> dev;
    const nvstx_status_t st = resolve(&Context::devices, dev_h, &ctx, &dev, d);
    if (st != NVSTX_OK) return st;
    if (context_failed()) return failed_context(d);
    if (out_region == nullptr || addr == nullptr)
      return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kNullArgument, "null argument");
    constexpr uint32_t kAccessAll =
        NVSTX_ACCESS_LOCAL_READ | NVSTX_ACCESS_LOCAL_WRITE | NVSTX_ACCESS_REMOTE_READ | NVSTX_ACCESS_REMOTE_WRITE;
    if (len == 0 || access == 0 || (access & ~kAccessAll) != 0)
      return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInvalidOp, "bad length or access");
    // SEAM-10 INV-FFI-05: the registration itself must not wrap the address space.
    const uintptr_t base = reinterpret_cast<uintptr_t>(addr);
    if (len > UINTPTR_MAX - base) return fail(d, NVSTX_E_OUT_OF_BOUNDS, msg::kOutOfBounds, "address range wraps");
    auto region = std::make_shared<Region>(dev, static_cast<uint8_t *>(addr), len, access, owner_tag);
    std::lock_guard<std::mutex> lock(dev->mu);
    if (dev->closed) return fail(d, NVSTX_E_STALE_HANDLE, msg::kStaleHandle, "device closed");
    const HandleResult c = ctx->regions.create(region, out_region);
    if (c.status != NVSTX_OK) return from(d, c);
    ++dev->regions;
    return NVSTX_OK;
  });
}

static nvstx_status_t api_region_deregister(nvstx_handle_t region_h, nvstx_error_detail_t *d) noexcept {
  return guard(d, FailScope::None, [&]() -> nvstx_status_t {
    std::shared_ptr<Context> ctx;
    std::shared_ptr<Region> r;
    const nvstx_status_t st = resolve(&Context::regions, region_h, &ctx, &r, d);
    if (st != NVSTX_OK) return st;
    // SEAM-10 INV-FFI-06: never while any task references the region (BUSY, nothing changed).
    if (!mark_region_dead_if_idle(*r)) {
      ctx->log.push(kLogInfo, NVSTX_VC_SHIM, msg::kBusy, "region_deregister refused: in flight or pinned");
      return fail(d, NVSTX_E_BUSY, msg::kBusy, "region in flight or pinned");
    }
    // Task 2b-ii (plan E3): tear down the device mapping. If that fails the device may still map the memory: the
    // region stays registered and dead (quarantine), and the caller must not free it (INV-FFI-06, INV-FFI-09).
    const nvstx_status_t rs = backend().region_release(*r);
    if (rs != NVSTX_OK) {
      ctx->log.push(kLogError, NVSTX_VC_DOCA, msg::kRegionReleaseFailed, "region_deregister: device unmap failed");
      return fail(d, rs, msg::kRegionReleaseFailed, "device mapping not torn down: region quarantined");
    }
    ctx->regions.destroy(region_h);
    std::lock_guard<std::mutex> lock(r->dev->mu);
    --r->dev->regions;
    return NVSTX_OK;
  });
}

static nvstx_status_t api_region_rekey(nvstx_handle_t region_h, nvstx_error_detail_t *d) noexcept {
  return guard(d, FailScope::None, [&]() -> nvstx_status_t {
    std::shared_ptr<Context> ctx;
    std::shared_ptr<Region> r;
    const nvstx_status_t st = resolve(&Context::regions, region_h, &ctx, &r, d);
    if (st != NVSTX_OK) return st;
    if (context_failed()) return failed_context(d);
    if (!lock_region_if_idle(*r)) return fail(d, NVSTX_E_BUSY, msg::kBusy, "region in flight");
    r->epoch.fetch_add(1, std::memory_order_acq_rel);
    unlock_region(*r);
    return NVSTX_OK;
  });
}

static nvstx_status_t api_region_relabel(nvstx_handle_t region_h, uint64_t new_owner_tag,
                                         nvstx_error_detail_t *d) noexcept {
  return guard(d, FailScope::None, [&]() -> nvstx_status_t {
    std::shared_ptr<Context> ctx;
    std::shared_ptr<Region> r;
    const nvstx_status_t st = resolve(&Context::regions, region_h, &ctx, &r, d);
    if (st != NVSTX_OK) return st;
    if (context_failed()) return failed_context(d);
    // SEAM-10 INV-FFI-17: only when idle (no export exists in B1, so no rekey is owed). The region is locked by
    // compare-and-swap from 0, so no submit can take a reference while the tag changes (INV-FFI-18).
    if (!lock_region_if_idle(*r)) return fail(d, NVSTX_E_BUSY, msg::kBusy, "region in flight");
    fault::pause(fault::Pause::RelabelLocked);  // FAULT_INJECTION test hook (B3a plan E7); no-op otherwise
    r->owner_tag.store(new_owner_tag, std::memory_order_release);
    unlock_region(*r);
    return NVSTX_OK;
  });
}

#define NVSTX_UNIMPLEMENTED(name, ...)                                                        \
  static nvstx_status_t name(__VA_ARGS__, nvstx_error_detail_t *d) noexcept {                 \
    return guard(d, FailScope::None, [&]() -> nvstx_status_t { return not_implemented(d); }); \
  }

NVSTX_UNIMPLEMENTED(api_region_export, nvstx_handle_t, uint32_t, uint8_t *, uint32_t, uint32_t *)
NVSTX_UNIMPLEMENTED(api_key_create, nvstx_handle_t, uint32_t, const uint8_t *, uint32_t, uint64_t, nvstx_handle_t *)
NVSTX_UNIMPLEMENTED(api_key_destroy, nvstx_handle_t)
NVSTX_UNIMPLEMENTED(api_peer_load, nvstx_handle_t, const uint8_t *, uint32_t, uint64_t, nvstx_handle_t *)
NVSTX_UNIMPLEMENTED(api_peer_unload, nvstx_handle_t)

// ---------------------------------------------------------------- engines and tasks (§3.7, §3.8, §3.10)

static nvstx_status_t api_engine_open(nvstx_handle_t dev_h, uint32_t engine_kind, const nvstx_engine_config_t *cfg,
                                      nvstx_handle_t *out_engine, nvstx_error_detail_t *d) noexcept {
  return guard(d, FailScope::Context, [&]() -> nvstx_status_t {
    std::shared_ptr<Context> ctx;
    std::shared_ptr<Device> dev;
    nvstx_status_t st = resolve(&Context::devices, dev_h, &ctx, &dev, d);
    if (st != NVSTX_OK) return st;
    if (context_failed()) return failed_context(d);
    if (out_engine == nullptr) return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kNullArgument, "null out_engine");
    if (engine_kind == 0 || engine_kind > kEngineKinds)
      return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInvalidOp, "unknown engine kind");
    if (!backend().engine_implemented(engine_kind))
      return fail(d, NVSTX_E_UNSUPPORTED, msg::kEngineNotImplemented, "engine not implemented in this build");
    // §3.3: a 1.0 caller (32 bytes) is still accepted; the ABI 1.1 fields are read only when struct_size covers them.
    st = check_header(cfg ? &cfg->hdr : nullptr, NVSTX_ENGINE_CONFIG_SIZE_V1_0, 0, d);
    if (st != NVSTX_OK) return st;
    if (cfg->flags != 0) return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kReservedNonZero, "no engine flags in v1.0");
    if (cfg->backend_id != 0)  // backend_id selects a NIXL backend only (§3.6)
      return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kInvalidOp, "backend_id is for NIXL only");
    if (cfg->max_outstanding == 0 || cfg->completion_ring != cfg->max_outstanding)
      return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kConfigLimit, "max_outstanding/completion_ring");
    const bool has_endpoint = cfg->hdr.struct_size >= sizeof(nvstx_engine_config_t);
    if (has_endpoint && cfg->reserved1 != 0)
      return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kReservedNonZero, "reserved engine config field non-zero");
    // ABI 1.1: CUOBJ_SERVER needs the endpoint its cuObjServer binds to; every other engine ignores it.
    if (engine_kind == NVSTX_ENGINE_CUOBJ_SERVER &&
        (!has_endpoint || !cuobj::endpoint_valid(cfg->endpoint_family, cfg->endpoint_port, cfg->endpoint_addr)))
      return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kCuobjEndpoint, "CUOBJ_SERVER needs a valid ABI 1.1 endpoint");
    fault::throw_if_requested(fault::hit(fault::Point::EngineOpen));
    nvstx_engine_caps_t caps[kEngineKinds];
    backend().capabilities(dev->index, caps);
    auto eng = std::make_shared<Engine>();
    eng->dev = dev;
    eng->kind = engine_kind;
    const uint32_t limit = caps[engine_kind - 1].max_outstanding;
    // Clamped to the engine's limit (§3.6). Task 2b-ii: a limit of 0 is "unavailable" (§3.12; DOCA reports none
    // before a context exists), not zero tasks; the backend's own setup then enforces what the device accepts.
    eng->max_outstanding = (limit != 0 && limit < cfg->max_outstanding) ? limit : cfg->max_outstanding;
    if (engine_kind == NVSTX_ENGINE_CUOBJ_SERVER) {  // validated above
      eng->endpoint_family = cfg->endpoint_family;
      eng->endpoint_port = cfg->endpoint_port;
      std::memcpy(eng->endpoint_addr, cfg->endpoint_addr, sizeof eng->endpoint_addr);
    }
    // SEAM-10 INV-FFI-27: shim file descriptors are O_CLOEXEC.
    eng->efd = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (eng->efd < 0) return detail_fill(d, NVSTX_E_RESOURCE_EXHAUSTED, NVSTX_VC_LIBC, msg::kNone, "eventfd failed");
    std::lock_guard<std::mutex> lock(dev->mu);
    if (dev->closed) {
      ::close(eng->efd);
      return fail(d, NVSTX_E_STALE_HANDLE, msg::kStaleHandle, "device closed");
    }
    const nvstx_status_t bs = backend().engine_open(*eng);  // task 2b-ii: the device context (DOCA)
    if (bs != NVSTX_OK) {
      ::close(eng->efd);
      return detail_fill(d, bs, eng->open_why != nullptr ? eng->open_component : NVSTX_VC_SHIM, msg::kBackendOpenFailed,
                         eng->open_why != nullptr ? eng->open_why : "backend engine setup failed");
    }
    // NIXL (S0.9 task 4 notes for the NIXL backend, not built yet: no backend implements NVSTX_ENGINE_NIXL, so
    // engine_implemented() refused above and this block is unreachable today):
    // - SEAM-10 INV-FFI-22: NIXL v1.5.2's UCX plugin passes its "engine_config" backend parameter unfiltered to
    //   ucp_config_modify (src/plugins/ucx/ucx_utils.cpp:512-522, config.cpp:64): any UCX key, the pinned process_env
    //   ones included. The backend must never take engine_config (or any NIXL backend parameter) from outside the
    //   shim; it sets only the explicit, pinned backend.
    // - SEAM-10 OD-FFI-16: the plugin forces UCX_RC_FENCE=none (ucx_utils.cpp:485-489: AMs need only be visible after
    //   earlier PUTs, which RC gives), so no UCX fence backs a NIXL STOP: fence_proof stays qualify-in-M0 (vendor-pins.toml).
#if defined(NVSTX_UCX_PROCESS_PINS) && NVSTX_UCX_PROCESS_PINS
    // SEAM-10 INV-FFI-12: UCP initialises inside the NIXL engine; the pins and libc's code must still be as at
    // ctx_create (signal handlers are checked at ctx_create only, XO ruling of 20 Nov 2026 (c)).
    if (engine_kind == NVSTX_ENGINE_NIXL) {
      const pins::Verdict pv = pins::verify_after_nixl_open();
      if (!pv.ok) {
        backend().engine_close(*eng);
        ::close(eng->efd);
        return fail(d, NVSTX_E_NOT_QUALIFIED, msg::kProcessPins, pv.text);
      }
    }
#endif
    const HandleResult c = ctx->engines.create(eng, out_engine);
    if (c.status != NVSTX_OK) {
      backend().engine_close(*eng);
      ::close(eng->efd);
      return from(d, c);
    }
    eng->handle = *out_engine;
    ++dev->engines;
    return NVSTX_OK;
  });
}

static nvstx_status_t api_engine_close(nvstx_handle_t eng_h, nvstx_error_detail_t *d) noexcept {
  return guard(d, FailScope::None, [&]() -> nvstx_status_t {
    std::shared_ptr<Context> ctx = current_context();
    if (!ctx) return no_context(d);
    return engine_close(*ctx, eng_h, d);
  });
}

static nvstx_status_t api_submit(nvstx_handle_t eng_h, const nvstx_op_t *op, nvstx_handle_t *out_task,
                                 nvstx_error_detail_t *d) noexcept {
  return engine_call(d, eng_h, [&](Context &ctx, const std::shared_ptr<Engine> &eng) -> nvstx_status_t {
    if (context_failed()) return failed_context(d);
    return engine_submit(ctx, eng, op, out_task, d);
  });
}

static nvstx_status_t api_poll(nvstx_handle_t eng_h, nvstx_completion_t *out, uint32_t cap, uint32_t *n_out,
                               nvstx_error_detail_t *d) noexcept {
  return engine_call(d, eng_h, [&](Context &ctx, const std::shared_ptr<Engine> &eng) -> nvstx_status_t {
    return engine_poll(ctx, *eng, out, cap, n_out, d);
  });
}

static nvstx_status_t api_event_fd(nvstx_handle_t eng_h, int32_t *out_fd, nvstx_error_detail_t *d) noexcept {
  return engine_call(d, eng_h, [&](Context &, const std::shared_ptr<Engine> &eng) -> nvstx_status_t {
    if (out_fd == nullptr) return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kNullArgument, "null out_fd");
    std::lock_guard<std::mutex> lock(eng->mu);
    *out_fd = eng->efd;  // owned by the engine, closed at engine_close; the caller must not close it
    return NVSTX_OK;
  });
}

static nvstx_status_t api_cancel(nvstx_handle_t task, nvstx_error_detail_t *d) noexcept {
  return guard(d, FailScope::None, [&]() -> nvstx_status_t {
    std::shared_ptr<Context> ctx = current_context();
    if (!ctx) return no_context(d);
    return engine_cancel(*ctx, task, d);
  });
}

static nvstx_status_t api_engine_fence(nvstx_handle_t eng_h, uint32_t mode, nvstx_fence_result_t *out,
                                       nvstx_error_detail_t *d) noexcept {
  return engine_call(d, eng_h, [&](Context &ctx, const std::shared_ptr<Engine> &eng) -> nvstx_status_t {
    return engine_fence(ctx, *eng, mode, out, d);
  });
}

// ---------------------------------------------------------------- diagnostics (§3.6, §3.18)

static nvstx_status_t api_log_drain(nvstx_handle_t ctx_h, nvstx_log_record_t *out, uint32_t cap, uint32_t *n_out,
                                    nvstx_error_detail_t *d) noexcept {
  return guard(d, FailScope::None, [&]() -> nvstx_status_t {
    std::shared_ptr<Context> c;
    const HandleResult r = context_table().lookup(ctx_h, &c);
    if (r.status != NVSTX_OK) return from(d, r);
    if (context_failed()) return failed_context(d);
    if (n_out == nullptr || (cap > 0 && out == nullptr))
      return fail(d, NVSTX_E_INVALID_ARGUMENT, msg::kNullArgument, "null output");
    *n_out = c->log.drain(out, cap);
    return NVSTX_OK;
  });
}

static nvstx_status_t api_debug_snapshot(nvstx_handle_t ctx_h, uint8_t *out, uint32_t cap, uint32_t *len,
                                         nvstx_error_detail_t *d) noexcept {
  return guard(d, FailScope::None, [&]() -> nvstx_status_t {
    std::shared_ptr<Context> c;
    const HandleResult r = context_table().lookup(ctx_h, &c);
    if (r.status != NVSTX_OK) return from(d, r);
    return write_debug_snapshot(*c, out, cap, len, d);  // allowed after a fail-stop: it is the diagnostic view
  });
}

}  // extern "C"

#ifdef NVSTX_SHIM_TESTING
void test_reset_process_state() noexcept {
  std::vector<nvstx_handle_t> hs;
  context_table().for_each([&](nvstx_handle_t h, const Context &) { hs.push_back(h); });
  for (nvstx_handle_t h : hs) context_table().destroy(h);
  set_current_context(nullptr);
  fault::clear_plan();
  reset_fail_stop_for_tests();
}
#endif

void fill_table(nvstx_api_v1_t *t) noexcept {
  std::memset(t, 0, sizeof *t);
  t->struct_size = sizeof *t;
  t->build_info = api_build_info;
  t->ctx_create = api_ctx_create;
  t->ctx_destroy = api_ctx_destroy;
  t->dev_enumerate = api_dev_enumerate;
  t->dev_open = api_dev_open;
  t->dev_capabilities = api_dev_capabilities;
  t->dev_counters = api_dev_counters;
  t->dev_fence = api_dev_fence;
  t->dev_close = api_dev_close;
  t->region_register = api_region_register;
  t->region_deregister = api_region_deregister;
  t->region_rekey = api_region_rekey;
  t->region_relabel = api_region_relabel;
  t->region_export = api_region_export;
  t->key_create = api_key_create;
  t->key_destroy = api_key_destroy;
  t->engine_open = api_engine_open;
  t->engine_close = api_engine_close;
  t->peer_load = api_peer_load;
  t->peer_unload = api_peer_unload;
  t->submit = api_submit;
  t->poll = api_poll;
  t->event_fd = api_event_fd;
  t->cancel = api_cancel;
  t->engine_fence = api_engine_fence;
  t->log_drain = api_log_drain;
  t->debug_snapshot = api_debug_snapshot;
}

}  // namespace nvstx

extern "C" NVSTX_EXPORT nvstx_status_t nvstx_shim_query_api(uint16_t abi_major, uint16_t min_abi_minor,
                                                            nvstx_api_v1_t *out, uint32_t out_size) noexcept {
  // SEAM-10 INV-FFI-01: the entry point is noexcept and contains every exception (no detail parameter here).
  try {
    // SEAM-10 INV-FFI-26: a different major or a minor newer than this shim is rejected.
    if (abi_major != NVSTX_SHIM_ABI_MAJOR || min_abi_minor > NVSTX_SHIM_ABI_MINOR) return NVSTX_E_ABI_MISMATCH;
    if (out == nullptr || out_size < 8) return NVSTX_E_INVALID_ARGUMENT;
    nvstx_api_v1_t table;
    nvstx::fill_table(&table);
    const uint32_t written = out_size < sizeof table ? out_size : static_cast<uint32_t>(sizeof table);
    table.struct_size = written;
    std::memcpy(out, &table, written);
    return NVSTX_OK;
  } catch (...) {
    return NVSTX_E_INTERNAL_EXCEPTION;
  }
}
