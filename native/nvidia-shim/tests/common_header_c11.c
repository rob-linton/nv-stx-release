/* T5-08 precursor (WP-M0-15 F47; SEAM-10 0.7 §3.3, SEAM-16 0.16 §3.19.4): the shared convention header, the shim
 * header and the SEAM-16 provider C ABI header compile together in one strict C11 translation unit, and the shared
 * layouts hold. Compiled by crates/nv-stx-nvidia-sys/build.rs and run by its tests common_header.rs and
 * ct_ext_86_provider_abi_layout.rs. The cases function returns the number of checks and writes the failures, so zero
 * checks reads as NO DATA, never as a pass. */
#include <stddef.h>

#include "../../include/nvstx_common.h"
#include "nvstx_nvidia_shim.h"
#include "ext-provider-abi.v1.h"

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
  /* the provider ABI shares the unit: its names do not collide with the shim's, and its table starts with the
   * shared header (SEAM-16 §3.19.4) */
  CHECK(NVSTX_PROVIDER_ABI_MAJOR == 1u);
  CHECK(offsetof(nvstx_provider_api_v1_t, hdr) == 0);
  CHECK(sizeof(((nvstx_provider_api_v1_t *)0)->hdr) == sizeof(nvstx_hdr_t));
#undef CHECK
  *failures = bad;
  return cases;
}

/* CT-EXT-86: the compiler's view of the provider ABI layout, as `<struct>.<field>` and `<struct>.sizeof` pairs. The
 * Rust test compares every pair with schemas/ffi/ext-provider-abi.v1.layout.json, a hand-written golden. */
typedef struct nvstx_layout_entry {
  const char *key;
  uint64_t value;
} nvstx_layout_entry_t;

#define NVSTX_SZ(t) {#t ".sizeof", sizeof(t)}
#define NVSTX_OFF(t, f) {#t "." #f, offsetof(t, f)}

static const nvstx_layout_entry_t provider_layout[] = {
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

const nvstx_layout_entry_t *nvstx_provider_layout_c11(uint32_t *n);

const nvstx_layout_entry_t *nvstx_provider_layout_c11(uint32_t *n) {
  *n = (uint32_t)(sizeof(provider_layout) / sizeof(provider_layout[0]));
  return provider_layout;
}
