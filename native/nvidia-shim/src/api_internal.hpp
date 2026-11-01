// Internal entry points shared by api_v1.cpp and the unit tests (never exported; nvstx_shim.map exports only
// nvstx_shim_query_api).
#pragma once
#include "nvstx_nvidia_shim.h"

namespace nvstx {

// Fills the ABI v1.0 function table (27 members in SEAM-10 §3.6 order) and sets struct_size to sizeof(*t).
void fill_table(nvstx_api_v1_t *t) noexcept;

#ifdef NVSTX_SHIM_TESTING
// Unit tests only (never in the shared library): drops the process context even when pinned regions keep it from
// being torn down through the ABI, as a process restart would; clears the fault plan and the fail-stop state.
void test_reset_process_state() noexcept;
// Task 2a: makes the null backend behave like a lazily discovering backend (DOCA): device_count() is 0 until the
// next discovery_status() call, as when ctx_create runs before discovery. Off by default.
void test_null_lazy_discovery(bool on) noexcept;
#endif

}  // namespace nvstx
