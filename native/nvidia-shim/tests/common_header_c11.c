/* T5-08 precursor (WP-M0-15 F47; SEAM-10 0.7 §3.3): the shared convention header and the shim header compile together
 * in one strict C11 translation unit, and the shared layouts hold. Compiled by crates/nv-stx-nvidia-sys/build.rs and
 * run by its test common_header.rs; the SEAM-16 provider header joins this unit in F47 part 2. The function returns
 * the number of checks and writes the failures, so zero checks reads as NO DATA, never as a pass. */
#include <stddef.h>

#include "../../include/nvstx_common.h"
#include "nvstx_nvidia_shim.h"

int nvstx_common_header_cases_c11(int *failures);

int nvstx_common_header_cases_c11(int *failures) {
  int cases = 0, bad = 0;
#define CHECK(cond) \
  do {              \
    ++cases;        \
    if (!(cond)) {  \
      ++bad;        \
    }               \
  } while (0)
  CHECK(sizeof(nvstx_hdr_t) == 16);
  CHECK(offsetof(nvstx_hdr_t, required_flags) == 8);
  CHECK(sizeof(nvstx_error_detail_t) == 120);
  CHECK(offsetof(nvstx_error_detail_t, message_id) == 20);
  CHECK(offsetof(nvstx_error_detail_t, message) == 24);
  CHECK(sizeof(nvstx_status_t) == 4);
  CHECK(NVSTX_OK == 0);
  CHECK(NVSTX_E_INTERNAL_EXCEPTION == -60);
  CHECK(NVSTX_E_PANIC == -63);
  CHECK(NVSTX_VC_UCX == 6u);
  /* the shim's own types still build on the moved ones */
  CHECK(sizeof(nvstx_handle_t) == 8);
#undef CHECK
  *failures = bad;
  return cases;
}
