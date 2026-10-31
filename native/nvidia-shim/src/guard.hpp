// Exception containment at the C ABI (SEAM-10 §3.11; INV-FFI-01).
// Every exported and table function runs its whole body inside nvstx::guard. No C++ exception crosses the boundary:
// std::bad_alloc -> NVSTX_E_NO_MEMORY, any other exception -> NVSTX_E_INTERNAL_EXCEPTION with a fail-stop of the
// named scope. The detail writers are noexcept and never allocate.
#pragma once
#include <exception>
#include <new>

#include "messages.hpp"
#include "nvstx_nvidia_shim.h"

namespace nvstx {

enum class FailScope { None, Engine, Context };

// Writes the detail record if the caller supplied one (nullable, §3.3). Returns `st` so call sites can `return`
// the result. Writes min(caller struct_size, sizeof) bytes and sets struct_size to the bytes written.
nvstx_status_t detail_fill(nvstx_error_detail_t *d, nvstx_status_t st, uint32_t component, uint32_t message_id,
                           const char *message) noexcept;

// Same, for text from a caught exception: truncated to the message field and scrubbed of anything that looks like an
// address (0x followed by hex digits), so no pointer value reaches a log or report (SEAM-10 §3.5, §7).
nvstx_status_t detail_fill_scrubbed(nvstx_error_detail_t *d, nvstx_status_t st, uint32_t message_id,
                                    const char *what) noexcept;

// Records a fail-stop of the given scope. A Context fail-stop marks the process context failed so later calls on it
// return NVSTX_E_INTERNAL (teardown excepted). An Engine fail-stop is engine-local: the engine-call wrapper marks the
// engine failed, and nothing is recorded here. Never throws, never allocates.
void fail_stop(FailScope scope) noexcept;
bool context_failed() noexcept;
void reset_fail_stop_for_tests() noexcept;  // unit tests only; not reachable through the ABI

template <class F>
nvstx_status_t guard(nvstx_error_detail_t *d, FailScope scope, F &&body) noexcept {
  // SEAM-10 INV-FFI-01: no C++ exception crosses the ABI; every exception is caught and translated here.
  try {
    return body();
  } catch (const std::bad_alloc &) {
    return detail_fill(d, NVSTX_E_NO_MEMORY, NVSTX_VC_SHIM, msg::kNoMemory, "allocation failed inside the shim");
  } catch (const std::exception &e) {
    fail_stop(scope);
    return detail_fill_scrubbed(d, NVSTX_E_INTERNAL_EXCEPTION, msg::kException, e.what());
  } catch (...) {
    fail_stop(scope);
    return detail_fill(d, NVSTX_E_INTERNAL_EXCEPTION, NVSTX_VC_SHIM, msg::kUnknownException,
                       "non-standard exception caught at the ABI boundary");
  }
}

}  // namespace nvstx
