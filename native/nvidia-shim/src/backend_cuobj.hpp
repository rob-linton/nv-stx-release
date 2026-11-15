// The real CUOBJ_SERVER engine (S0.9 task 3, WP-M0-09 task 3) over libcuobjserver.so.2 (cuObject server 2.0.0.109,
// vendor-pins.toml). Built only with -DNVSTX_CUOBJ_BACKEND=ON, which needs the pinned cuobj headers in the vendor
// sysroot and the DOCA backend (the aarch64 BlueField build); the DOCA backend hands engine kind 7 to these functions.
// x86 developer builds and the null build never include or link it.
//
// The functions have the Backend hook contracts of objects.hpp (engine_open, engine_close, submit, progress): each
// runs with the engine lock held, inside the calling API entry's guard, and is noexcept: every exception the vendor
// C++ library throws is caught here (SEAM-10 INV-FFI-01).
#pragma once
#include <cstdint>

#include "objects.hpp"

namespace nvstx {
namespace cuobj_backend {

// Constructs the engine's cuObjServer from its ABI 1.1 endpoint and allocates its one channel. A failure sets
// e.open_why/e.open_component and leaves nothing behind.
nvstx_status_t engine_open(Engine &e) noexcept;
// Frees the channel and the cuObjServer when no task can still be in the device; otherwise keeps both (never freed
// while the device may use them).
void engine_close(Engine &e) noexcept;
// One validated CUOBJ_PULL/CUOBJ_PUSH: registers the local ranges, then submits asynchronously. Never blocks on the
// transfer and never retries a vendor call.
nvstx_status_t submit(Engine &e, Task &t) noexcept;
// Returns the tasks the vendor reported done (poll on the engine's channel), and failures decided at submit.
uint32_t progress(Engine &e, Done *out, uint32_t cap) noexcept;

}  // namespace cuobj_backend
}  // namespace nvstx
