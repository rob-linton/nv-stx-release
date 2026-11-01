// The fabric shim's backend interface (SEAM-10 §3.24). Exactly one backend is compiled into a library, chosen by the
// CMake option NVSTX_FABRIC_BACKEND; this version has the null backend only. Backend functions may throw: the API
// layer (api.cpp) calls them inside NVSTX_FABRIC_GUARD, so no exception reaches the ABI.
#pragma once
#include <cstdint>

#include "nvstx_fabric_shim.h"

namespace nvstx_fabric {

// The backend's name, NUL-terminated, at most 15 characters ("null").
const char *backend_name() noexcept;

// The NVSTX_FABRIC_BUILD_* bits this backend contributes (the null backend sets NVSTX_FABRIC_BUILD_NULL_BACKEND).
uint32_t backend_build_flags() noexcept;

// Fills `r`, which the caller has zeroed and sized: provider, device_count and the emulation bytes.
void backend_probe(nvstx_fabric_report_t &r);

}  // namespace nvstx_fabric
