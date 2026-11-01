// Exception containment at the fabric shim's C ABI (SEAM-10 §3.24, which applies §3.11 unchanged; INV-FFI-01).
// Every exported and table function runs its whole body inside nvstx_fabric::guard. No C++ exception crosses the
// boundary: std::bad_alloc -> NVSTX_FABRIC_E_NO_MEMORY, anything else -> NVSTX_FABRIC_E_INTERNAL_EXCEPTION.
#pragma once
#include <exception>
#include <new>

#include "nvstx_fabric_shim.h"

namespace nvstx_fabric {

template <class F>
nvstx_fabric_status_t guard(F &&body) noexcept {
  // SEAM-10 INV-FFI-01: no C++ exception crosses the ABI; every exception is caught and translated here.
  try {
    return body();
  } catch (const std::bad_alloc &) {
    return NVSTX_FABRIC_E_NO_MEMORY;
  } catch (...) {
    return NVSTX_FABRIC_E_INTERNAL_EXCEPTION;
  }
}

}  // namespace nvstx_fabric

// The guard as §3.24 names it: NVSTX_FABRIC_GUARD({ ...; return status; })
#define NVSTX_FABRIC_GUARD(...) ::nvstx_fabric::guard([&]() -> nvstx_fabric_status_t __VA_ARGS__)
