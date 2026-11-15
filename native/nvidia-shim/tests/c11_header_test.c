/* The ABI header compiles as strict C11 (-std=c11 -pedantic -Wpadded -Werror) and the layouts the seam states hold
 * from C (SEAM-10 §3.3; INV-FFI-26). The header's own _Static_asserts run at compile time; this file repeats the
 * stated offsets at run time so a failing case is printed, and counts its cases (zero cases is NO DATA). */
#include <stddef.h>
#include <stdio.h>

#include "nvstx_nvidia_shim.h"

static int cases, failures;
#define EXPECT_EQ(a, b)                                                                     \
  do {                                                                                      \
    ++cases;                                                                                \
    if ((size_t)(a) != (size_t)(b)) {                                                       \
      ++failures;                                                                           \
      printf("FAIL %s:%d %s == %zu, expected %zu\n", __FILE__, __LINE__, #a, (size_t)(a), (size_t)(b)); \
    }                                                                                       \
  } while (0)

int main(void) {
  EXPECT_EQ(sizeof(nvstx_hdr_t), 16);
  EXPECT_EQ(sizeof(nvstx_handle_t), 8);
  EXPECT_EQ(sizeof(nvstx_error_detail_t), 120);
  EXPECT_EQ(offsetof(nvstx_error_detail_t, message), 24);
  EXPECT_EQ(sizeof(nvstx_name_t), 32);
  EXPECT_EQ(sizeof(nvstx_ctx_config_t), 56);
  EXPECT_EQ(offsetof(nvstx_ctx_config_t, fault_seed), 48);
  EXPECT_EQ(sizeof(nvstx_engine_config_t), 56);                                     /* ABI 1.1 */
  EXPECT_EQ(offsetof(nvstx_engine_config_t, endpoint_family), NVSTX_ENGINE_CONFIG_SIZE_V1_0);
  EXPECT_EQ(offsetof(nvstx_engine_config_t, endpoint_addr), 40);
  EXPECT_EQ(sizeof(nvstx_fence_result_t), 40);
  EXPECT_EQ(sizeof(nvstx_counter_t), 24);
  EXPECT_EQ(sizeof(nvstx_log_record_t), 160);
  EXPECT_EQ(sizeof(nvstx_build_info_t), 256);
  EXPECT_EQ(offsetof(nvstx_build_info_t, tree_digest), 24);
  EXPECT_EQ(offsetof(nvstx_build_info_t, compiler), 160);
  EXPECT_EQ(sizeof(nvstx_dev_info_t), 192);
  EXPECT_EQ(sizeof(nvstx_range_t), 24);
  EXPECT_EQ(sizeof(nvstx_op_params_t), 192);
  EXPECT_EQ(sizeof(nvstx_op_t), 272);
  EXPECT_EQ(offsetof(nvstx_op_t, params), 80);
  EXPECT_EQ(sizeof(nvstx_completion_t), 80);
  EXPECT_EQ(offsetof(nvstx_completion_t, bytes_out), 48);
  EXPECT_EQ(sizeof(nvstx_api_v1_t), 8 + 27 * sizeof(void *));
  EXPECT_EQ(offsetof(nvstx_api_v1_t, build_info), 8);
  EXPECT_EQ(offsetof(nvstx_api_v1_t, debug_snapshot), 8 + 26 * sizeof(void *));
  printf("c11_header_test cases=%d failures=%d\n", cases, failures);
  if (cases == 0) return 2; /* NO DATA */
  return failures == 0 ? 0 : 1;
}
