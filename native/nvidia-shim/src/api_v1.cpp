// ABI v1.0 function table and the single exported symbol (SEAM-10 §3.2, §3.3, §3.6).
//
// WP-M0-09 task 1 part A: implemented members are build_info, ctx_create, ctx_destroy and log_drain. Every other
// member is present, guarded and returns NVSTX_E_UNSUPPORTED with message "not implemented in this build"; part B
// adds the null-backend devices, regions, engines and the completion path. Part A builds exist only as NULL_BACKEND
// test builds, which production admission rejects (SEAM-10 §3.2 step 4, §3.19; CT-FFI-25), so an UNSUPPORTED from an
// unimplemented member can never reach an admitted artifact.
#include <cstring>
#include <memory>

#include "api_internal.hpp"
#include "guard.hpp"
#include "handles.hpp"
#include "messages.hpp"
#include "nvstx_nvidia_shim.h"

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

struct Context {
  nvstx_ctx_config_t config;
};

// One context per process (SEAM-10 §3.2 step 5): a table of capacity 1.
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

// §3.3: struct_size >= the size the ABI minor defined; unknown required_flags -> ABI_MISMATCH (never stripped).
nvstx_status_t check_header(const nvstx_hdr_t *h, uint32_t min_size, uint64_t known_required,
                            nvstx_error_detail_t *d) noexcept {
  if (h == nullptr) return detail_fill(d, NVSTX_E_INVALID_ARGUMENT, NVSTX_VC_SHIM, msg::kNullArgument, "null struct");
  if (h->struct_size < min_size)
    return detail_fill(d, NVSTX_E_INVALID_ARGUMENT, NVSTX_VC_SHIM, msg::kBadStructSize, "struct_size too small");
  // SEAM-10 INV-FFI-26: an unknown required flag is rejected, never stripped.
  if ((h->required_flags & ~known_required) != 0)
    return detail_fill(d, NVSTX_E_ABI_MISMATCH, NVSTX_VC_SHIM, msg::kUnknownRequiredFlag, "unknown required flag");
  return NVSTX_OK;
}

// §3.11: after a context fail-stop the context only accepts teardown (ctx_destroy); everything else is INTERNAL.
nvstx_status_t failed_context(nvstx_error_detail_t *d) noexcept {
  return detail_fill(d, NVSTX_E_INTERNAL, NVSTX_VC_SHIM, msg::kContextFailed, "context fail-stopped");
}

nvstx_status_t not_implemented(nvstx_error_detail_t *d) noexcept {
  return detail_fill(d, NVSTX_E_UNSUPPORTED, NVSTX_VC_SHIM, msg::kNotImplemented, "not implemented in this build");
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

}  // namespace

extern "C" {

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
    if (out_ctx == nullptr)
      return detail_fill(d, NVSTX_E_INVALID_ARGUMENT, NVSTX_VC_SHIM, msg::kNullArgument, "null out_ctx");
    if (cfg->reserved != 0)
      return detail_fill(d, NVSTX_E_INVALID_ARGUMENT, NVSTX_VC_SHIM, msg::kReservedNonZero, "reserved field non-zero");
    const uint32_t limits[] = {cfg->max_devices, cfg->max_regions, cfg->max_engines,
                               cfg->max_keys,    cfg->max_peers,   cfg->log_ring_entries};
    for (uint32_t v : limits)
      if (v == 0 || v > kHardLimit)
        return detail_fill(d, NVSTX_E_INVALID_ARGUMENT, NVSTX_VC_SHIM, msg::kConfigLimit,
                           "configuration limit out of range");
    auto ctx = std::make_unique<Context>();
    std::memcpy(&ctx->config, cfg, sizeof(nvstx_ctx_config_t));
    const HandleResult r = context_table().create(std::move(ctx), out_ctx);
    if (r.status == NVSTX_E_RESOURCE_EXHAUSTED && r.message_id == msg::kHandleTableFull)
      return detail_fill(d, r.status, NVSTX_VC_SHIM, msg::kOneContextPerProcess, "one context per process");
    return from(d, r);
  });
}

static nvstx_status_t api_ctx_destroy(nvstx_handle_t ctx, nvstx_error_detail_t *d) noexcept {
  return guard(d, FailScope::Context, [&]() -> nvstx_status_t {
    // Part A has no devices, so the "no open device" precondition (§3.4) always holds.
    return from(d, context_table().destroy(ctx));
  });
}

static nvstx_status_t api_log_drain(nvstx_handle_t ctx, nvstx_log_record_t *out, uint32_t cap, uint32_t *n_out,
                                    nvstx_error_detail_t *d) noexcept {
  return guard(d, FailScope::None, [&]() -> nvstx_status_t {
    Context *c = nullptr;
    const HandleResult r = context_table().lookup(ctx, &c);
    if (r.status != NVSTX_OK) return from(d, r);
    if (context_failed()) return failed_context(d);
    if (n_out == nullptr || (cap > 0 && out == nullptr))
      return detail_fill(d, NVSTX_E_INVALID_ARGUMENT, NVSTX_VC_SHIM, msg::kNullArgument, "null output");
    *n_out = 0;  // part A has no log producers; the bounded ring arrives with the part B backends
    return NVSTX_OK;
  });
}

#define NVSTX_UNIMPLEMENTED(name, ...)                                              \
  static nvstx_status_t name(__VA_ARGS__, nvstx_error_detail_t *d) noexcept {        \
    return guard(d, FailScope::None, [&]() -> nvstx_status_t { return not_implemented(d); }); \
  }

NVSTX_UNIMPLEMENTED(api_dev_enumerate, nvstx_handle_t, const nvstx_name_t *, uint32_t, nvstx_dev_info_t *, uint32_t,
                    uint32_t *)
NVSTX_UNIMPLEMENTED(api_dev_open, nvstx_handle_t, const nvstx_name_t *, uint64_t, nvstx_handle_t *)
NVSTX_UNIMPLEMENTED(api_dev_capabilities, nvstx_handle_t, nvstx_engine_caps_t *, uint32_t, uint32_t *)
NVSTX_UNIMPLEMENTED(api_dev_counters, nvstx_handle_t, nvstx_counter_t *, uint32_t, uint32_t *)
NVSTX_UNIMPLEMENTED(api_dev_fence, nvstx_handle_t, nvstx_fence_result_t *)
NVSTX_UNIMPLEMENTED(api_dev_close, nvstx_handle_t)
NVSTX_UNIMPLEMENTED(api_region_register, nvstx_handle_t, void *, uint64_t, uint32_t, uint64_t, nvstx_handle_t *)
NVSTX_UNIMPLEMENTED(api_region_deregister, nvstx_handle_t)
NVSTX_UNIMPLEMENTED(api_region_rekey, nvstx_handle_t)
NVSTX_UNIMPLEMENTED(api_region_relabel, nvstx_handle_t, uint64_t)
NVSTX_UNIMPLEMENTED(api_region_export, nvstx_handle_t, uint32_t, uint8_t *, uint32_t, uint32_t *)
NVSTX_UNIMPLEMENTED(api_key_create, nvstx_handle_t, uint32_t, const uint8_t *, uint32_t, uint64_t, nvstx_handle_t *)
NVSTX_UNIMPLEMENTED(api_key_destroy, nvstx_handle_t)
NVSTX_UNIMPLEMENTED(api_engine_open, nvstx_handle_t, uint32_t, const nvstx_engine_config_t *, nvstx_handle_t *)
NVSTX_UNIMPLEMENTED(api_engine_close, nvstx_handle_t)
NVSTX_UNIMPLEMENTED(api_peer_load, nvstx_handle_t, const uint8_t *, uint32_t, uint64_t, nvstx_handle_t *)
NVSTX_UNIMPLEMENTED(api_peer_unload, nvstx_handle_t)
NVSTX_UNIMPLEMENTED(api_submit, nvstx_handle_t, const nvstx_op_t *, nvstx_handle_t *)
NVSTX_UNIMPLEMENTED(api_poll, nvstx_handle_t, nvstx_completion_t *, uint32_t, uint32_t *)
NVSTX_UNIMPLEMENTED(api_event_fd, nvstx_handle_t, int32_t *)
NVSTX_UNIMPLEMENTED(api_cancel, nvstx_handle_t)
NVSTX_UNIMPLEMENTED(api_engine_fence, nvstx_handle_t, uint32_t, nvstx_fence_result_t *)
NVSTX_UNIMPLEMENTED(api_debug_snapshot, nvstx_handle_t, uint8_t *, uint32_t, uint32_t *)

}  // extern "C"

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
