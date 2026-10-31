// Internal entry points shared by api_v1.cpp and the unit tests (never exported; nvstx_shim.map exports only
// nvstx_shim_query_api).
#pragma once
#include "nvstx_nvidia_shim.h"

namespace nvstx {

// Fills the ABI v1.0 function table (27 members in SEAM-10 §3.6 order) and sets struct_size to sizeof(*t).
void fill_table(nvstx_api_v1_t *t) noexcept;

}  // namespace nvstx
