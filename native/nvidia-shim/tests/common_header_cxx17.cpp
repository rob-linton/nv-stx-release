// T5-08 precursor (WP-M0-15 F47; SEAM-10 0.7 §3.3, SEAM-16 0.16 §3.19.4): the shared convention header, the shim
// header and the SEAM-16 provider C ABI header compile together in one C++17 translation unit, and the shared layouts
// hold. Compiled by crates/nv-stx-nvidia-sys/build.rs and run by its tests common_header.rs and
// ct_ext_86_provider_abi_layout.rs. Returns the number of checks and writes the failures (zero checks is NO DATA).
#include <cstddef>
#include <cstdint>
#include <type_traits>

#include "../../include/nvstx_common.h"
#include "nvstx_nvidia_shim.h"
#include "ext-provider-abi.v1.h"

extern "C" int nvstx_common_header_cases_cxx17(int *failures) noexcept {
  int cases = 0;
  int bad = 0;
  auto check = [&](bool cond) {
    ++cases;
    if (!cond) {
      ++bad;
    }
  };
  check(sizeof(nvstx_hdr_t) == 16);
  check(offsetof(nvstx_hdr_t, required_flags) == 8);
  check(sizeof(nvstx_error_detail_t) == 120);
  check(offsetof(nvstx_error_detail_t, message) == 24);
  check(std::is_same<nvstx_status_t, std::int32_t>::value);
  check(std::is_standard_layout<nvstx_hdr_t>::value);
  check(std::is_standard_layout<nvstx_error_detail_t>::value);
  check(NVSTX_E_PANIC == -63);
  check(sizeof(nvstx_handle_t) == 8);
  // the provider ABI: standard layout, every function returns nvstx_status_t (a uint32_t could not carry -63)
  check(std::is_standard_layout<nvstx_provider_api_v1_t>::value);
  check(std::is_same<decltype(&nvstx_provider_query_v1),
                     nvstx_status_t (*)(std::uint32_t, std::uint32_t, nvstx_provider_api_v1_t *, std::uint64_t)>::value);
  check(std::is_same<decltype(nvstx_provider_api_v1_t::fini), nvstx_status_t (*)(nvstx_provider_ctx_t)>::value);
  check(std::is_same<decltype(nvstx_provider_api_v1_t::cancel),
                     nvstx_status_t (*)(nvstx_provider_ctx_t, std::uint64_t)>::value);
  *failures = bad;
  return cases;
}

// CT-EXT-86: the C++ compiler's view of the provider ABI layout (same keys as the C11 unit).
struct nvstx_layout_entry_cxx {
  const char *key;
  std::uint64_t value;
};

#define NVSTX_SZ(t) {#t ".sizeof", sizeof(t)}
#define NVSTX_OFF(t, f) {#t "." #f, offsetof(t, f)}

static const nvstx_layout_entry_cxx provider_layout_cxx[] = {
    NVSTX_SZ(nvstx_provider_ctx_t),
    NVSTX_OFF(nvstx_provider_ctx_t, hi),
    NVSTX_OFF(nvstx_provider_ctx_t, lo),
    NVSTX_SZ(nvstx_provider_buf_t),
    NVSTX_OFF(nvstx_provider_buf_t, ptr),
    NVSTX_OFF(nvstx_provider_buf_t, len),
    NVSTX_OFF(nvstx_provider_buf_t, class_tag),
    NVSTX_OFF(nvstx_provider_buf_t, flags),
    NVSTX_SZ(nvstx_provider_api_v1_t),
    NVSTX_OFF(nvstx_provider_api_v1_t, hdr),
    NVSTX_OFF(nvstx_provider_api_v1_t, family),
    NVSTX_OFF(nvstx_provider_api_v1_t, family_major),
    NVSTX_OFF(nvstx_provider_api_v1_t, family_minor),
    NVSTX_OFF(nvstx_provider_api_v1_t, reserved0),
    NVSTX_OFF(nvstx_provider_api_v1_t, reserved1),
    NVSTX_OFF(nvstx_provider_api_v1_t, describe),
    NVSTX_OFF(nvstx_provider_api_v1_t, init),
    NVSTX_OFF(nvstx_provider_api_v1_t, submit_batch),
    NVSTX_OFF(nvstx_provider_api_v1_t, poll),
    NVSTX_OFF(nvstx_provider_api_v1_t, cancel),
    NVSTX_OFF(nvstx_provider_api_v1_t, fini),
    NVSTX_SZ(nvstx_provider_ec_req_v1_t),
    NVSTX_OFF(nvstx_provider_ec_req_v1_t, hdr),
    NVSTX_OFF(nvstx_provider_ec_req_v1_t, op),
    NVSTX_OFF(nvstx_provider_ec_req_v1_t, coding_scheme),
    NVSTX_OFF(nvstx_provider_ec_req_v1_t, coding_matrix_version),
    NVSTX_OFF(nvstx_provider_ec_req_v1_t, k),
    NVSTX_OFF(nvstx_provider_ec_req_v1_t, m),
    NVSTX_OFF(nvstx_provider_ec_req_v1_t, reserved0),
    NVSTX_OFF(nvstx_provider_ec_req_v1_t, present),
    NVSTX_OFF(nvstx_provider_ec_req_v1_t, fragment_len),
};

extern "C" const nvstx_layout_entry_cxx *nvstx_provider_layout_cxx17(std::uint32_t *n) noexcept {
  *n = static_cast<std::uint32_t>(sizeof(provider_layout_cxx) / sizeof(provider_layout_cxx[0]));
  return provider_layout_cxx;
}
