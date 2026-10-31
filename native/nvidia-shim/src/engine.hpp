// Engines, tasks and the completion contract (SEAM-10 §3.7-§3.10; plan N3, N4). Called from api_v1.cpp inside the
// guards; every function returns a status and fills the detail record on failure.
#pragma once
#include <memory>

#include "objects.hpp"

namespace nvstx {

// Region in-flight counter with a "dead" bit: region_deregister sets it with a compare-and-swap from 0, and
// take_region_ref refuses a dead region, so a submit can never take a reference on a region that is being
// deregistered (no DMA into memory the owner believes released; INV-FFI-06).
constexpr uint32_t kRegionDead = 0x80000000u;
// Set while region_relabel/region_rekey change an idle region: no reference can be taken meanwhile, so a submit can
// never take a reference under one owner tag and run under another (INV-FFI-17, INV-FFI-18).
constexpr uint32_t kRegionLocked = 0x40000000u;
constexpr uint32_t kRegionFlags = kRegionDead | kRegionLocked;
bool take_region_ref(Region &r) noexcept;
void drop_region_ref(Region &r) noexcept;
bool mark_region_dead_if_idle(Region &r) noexcept;
bool lock_region_if_idle(Region &r) noexcept;
void unlock_region(Region &r) noexcept;

nvstx_status_t engine_submit(Context &ctx, const std::shared_ptr<Engine> &eng, const nvstx_op_t *op,
                             nvstx_handle_t *out_task, nvstx_error_detail_t *d);
nvstx_status_t engine_poll(Context &ctx, Engine &eng, nvstx_completion_t *out, uint32_t cap, uint32_t *n_out,
                           nvstx_error_detail_t *d);
nvstx_status_t engine_cancel(Context &ctx, nvstx_handle_t task, nvstx_error_detail_t *d);
nvstx_status_t engine_fence(Context &ctx, Engine &eng, uint32_t mode, nvstx_fence_result_t *out,
                            nvstx_error_detail_t *d);
nvstx_status_t engine_close(Context &ctx, nvstx_handle_t h, nvstx_error_detail_t *d);

}  // namespace nvstx
