// The UCX process-global pins, compiled in from vendor-pins.toml (S0.9 task 4). CMake (cmake/ProcessPins.cmake)
// generates process_pins.inc at configure time from [profile.<NVSTX_VENDOR_PROFILE>.process_env], so the shim and the
// role units' Environment= lines (checked against the same table by nv-stx-config's unit tests) share one source.
// Built only with NVSTX_UCX_NIXL=ON.
#include "process_pins.hpp"

namespace nvstx::pins {
namespace {
// SEAM-10 INV-FFI-12: the pins come only from the pinned vendor-pins.toml profile, never from configuration or input.
const Pin kTable[] = {
#include "process_pins.inc"
};
}  // namespace

const Pin *table(size_t *n) noexcept {
  *n = sizeof kTable / sizeof kTable[0];
  return kTable;
}

}  // namespace nvstx::pins
