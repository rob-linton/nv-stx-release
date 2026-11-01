// The fabric shim's ABI v0.1 entry points (SEAM-10 §3.24): the one exported symbol and the v0 table.
// Every function is noexcept and runs inside NVSTX_FABRIC_GUARD (INV-FFI-01). The table is static and immutable, and
// the library is never unloaded (INV-FFI-33), so the pointer handed out by nvstx_fabric_query_api stays valid.
#include <cstring>

#include "backend.hpp"
#include "guard.hpp"
#include "nvstx_fabric_shim.h"

namespace {

// Copies a NUL-terminated string into a fixed field, truncating, and leaves the rest of the field zero.
template <size_t N>
void put_str(char (&dst)[N], const char *src) noexcept {
  size_t n = std::strlen(src);
  if (n > N - 1) n = N - 1;
  std::memcpy(dst, src, n);
  std::memset(dst + n, 0, N - n);
}

nvstx_fabric_status_t fabric_build_info(nvstx_fabric_build_info_t *out) noexcept {
  return NVSTX_FABRIC_GUARD({
    if (out == nullptr || out->struct_size < sizeof(nvstx_fabric_build_info_t)) return NVSTX_FABRIC_E_INVALID_ARGUMENT;
    std::memset(out, 0, sizeof(*out));
    out->struct_size = static_cast<uint32_t>(sizeof(*out));
    out->build_flags = nvstx_fabric::backend_build_flags();
    put_str(out->backend, nvstx_fabric::backend_name());
    put_str(out->seam_version, NVSTX_FABRIC_SEAM_VERSION);
    return NVSTX_FABRIC_OK;
  });
}

nvstx_fabric_status_t fabric_probe(nvstx_fabric_report_t *out) noexcept {
  return NVSTX_FABRIC_GUARD({
    if (out == nullptr || out->struct_size < sizeof(nvstx_fabric_report_t)) return NVSTX_FABRIC_E_INVALID_ARGUMENT;
    nvstx_fabric_report_t r;
    std::memset(&r, 0, sizeof(r));
    r.struct_size = static_cast<uint32_t>(sizeof(r));
    nvstx_fabric::backend_probe(r);
    r.provider[sizeof(r.provider) - 1] = '\0';  // a backend bug never yields an unterminated string
    std::memset(r.reserved, 0, sizeof(r.reserved));
    std::memcpy(out, &r, sizeof(r));  // written only after the backend returned: no partial report on an exception
    return NVSTX_FABRIC_OK;
  });
}

const nvstx_fabric_api_v0_t kTable = {
    static_cast<uint32_t>(sizeof(nvstx_fabric_api_v0_t)),
    NVSTX_FABRIC_ABI_MAJOR,
    NVSTX_FABRIC_ABI_MINOR,
    0u,
    &fabric_build_info,
    &fabric_probe,
};

}  // namespace

extern "C" NVSTX_FABRIC_EXPORT nvstx_fabric_status_t nvstx_fabric_query_api(uint32_t abi_major, uint32_t abi_minor,
                                                                            const nvstx_fabric_api_v0_t **out) noexcept {
  return NVSTX_FABRIC_GUARD({
    if (out == nullptr) return NVSTX_FABRIC_E_INVALID_ARGUMENT;
    *out = nullptr;
    // SEAM-10 INV-FFI-26: a major mismatch or a minor newer than this shim is refused, never stripped.
    if (abi_major != NVSTX_FABRIC_ABI_MAJOR || abi_minor > NVSTX_FABRIC_ABI_MINOR) return NVSTX_FABRIC_E_ABI_MISMATCH;
    *out = &kTable;
    return NVSTX_FABRIC_OK;
  });
}
