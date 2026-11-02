// T5-08 precursor (WP-M0-15 F47; SEAM-10 0.7 §3.3): the shared convention header and the shim header compile together
// in one C++17 translation unit, and the shared layouts hold. Compiled by crates/nv-stx-nvidia-sys/build.rs and run
// by its test common_header.rs; the SEAM-16 provider header joins this unit in F47 part 2. Returns the number of
// checks and writes the failures (zero checks is NO DATA).
#include <cstddef>
#include <cstdint>
#include <type_traits>

#include "../../include/nvstx_common.h"
#include "nvstx_nvidia_shim.h"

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
  *failures = bad;
  return cases;
}
