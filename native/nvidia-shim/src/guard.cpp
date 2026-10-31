// Detail writers and fail-stop state for nvstx::guard (SEAM-10 §3.5, §3.11).
#include "guard.hpp"

#include <atomic>
#include <cstddef>
#include <cstring>

namespace nvstx {

namespace {
std::atomic<bool> g_context_failed{false};

constexpr size_t kMessageOffset = offsetof(nvstx_error_detail_t, message);

bool is_hex(char c) noexcept {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}
}  // namespace

bool context_failed() noexcept { return g_context_failed.load(std::memory_order_acquire); }
void reset_fail_stop_for_tests() noexcept { g_context_failed.store(false, std::memory_order_release); }

void fail_stop(FailScope scope) noexcept {
  // Part B1 (plan N4 amendment): an engine-scope fail-stop is engine-local. The engine-call wrapper in api_v1.cpp
  // marks that engine failed before the exception reaches here, so only a context-scope fail-stop is recorded here.
  if (scope == FailScope::Context) g_context_failed.store(true, std::memory_order_release);
}

nvstx_status_t detail_fill(nvstx_error_detail_t *d, nvstx_status_t st, uint32_t component, uint32_t message_id,
                           const char *message) noexcept {
  if (d == nullptr || d->struct_size < kMessageOffset) return st;  // too small for any field: leave untouched
  const uint32_t caller_size = d->struct_size;
  nvstx_error_detail_t out;
  std::memset(&out, 0, sizeof out);
  out.struct_version = 1;
  out.vendor_code = 0;
  out.vendor_component = component;
  out.message_id = message_id;
  if (message != nullptr) {
    size_t n = std::strlen(message);
    if (n > sizeof out.message - 1) n = sizeof out.message - 1;
    std::memcpy(out.message, message, n);
  }
  const uint32_t written = caller_size < sizeof out ? caller_size : static_cast<uint32_t>(sizeof out);
  out.struct_size = written;
  std::memcpy(d, &out, written);
  return st;
}

nvstx_status_t detail_fill_scrubbed(nvstx_error_detail_t *d, nvstx_status_t st, uint32_t message_id,
                                    const char *what) noexcept {
  char buf[sizeof(nvstx_error_detail_t::message)];
  size_t j = 0;
  if (what != nullptr) {
    for (size_t i = 0; what[i] != '\0' && j < sizeof buf - 1; ++i) {
      if (what[i] == '0' && (what[i + 1] == 'x' || what[i + 1] == 'X') && is_hex(what[i + 2])) {
        // Replace an address-like token with a marker so no pointer value is reported.
        const char *marker = "0x?";
        for (size_t k = 0; marker[k] != '\0' && j < sizeof buf - 1; ++k) buf[j++] = marker[k];
        i += 2;
        while (is_hex(what[i + 1])) ++i;
        continue;
      }
      const unsigned char c = static_cast<unsigned char>(what[i]);
      buf[j++] = (c >= 0x20 && c < 0x7f) ? what[i] : '?';
    }
  }
  buf[j] = '\0';
  return detail_fill(d, st, NVSTX_VC_SHIM, message_id, buf);
}

}  // namespace nvstx
