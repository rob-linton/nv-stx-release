/* Compiles the fabric shim header as strict C11, so its _Static_assert layout checks (SEAM-10 §3.24) run on the C
 * side as well as in C++. */
#include "nvstx_fabric_shim.h"

/* One definition so the translation unit is not empty (-pedantic). */
const uint32_t nvstx_fabric_header_c11_abi_major = NVSTX_FABRIC_ABI_MAJOR;
