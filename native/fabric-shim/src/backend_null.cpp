// The null backend (SEAM-10 §3.24): opens nothing, links no vendor library and reports no device. With it the fabric
// provider can never qualify on any host (provider "" is not "efa"), and production admission refuses the build
// (NVSTX_FABRIC_BUILD_NULL_BACKEND, as INV-FFI-24).
#include "backend.hpp"

namespace nvstx_fabric {

const char *backend_name() noexcept { return "null"; }

uint32_t backend_build_flags() noexcept { return NVSTX_FABRIC_BUILD_NULL_BACKEND; }

void backend_probe(nvstx_fabric_report_t &r) {
  r.device_count = 0;
  r.provider[0] = '\0';
  r.write_emulated = static_cast<uint8_t>(NVSTX_FABRIC_EMULATION_UNKNOWN);
  r.read_emulated = static_cast<uint8_t>(NVSTX_FABRIC_EMULATION_UNKNOWN);
}

}  // namespace nvstx_fabric
