// UCX 1.22.0 / NIXL 1.5.2 compile-and-link probe (WP-M0-09 task 1 part B2, plan P5; SEAM-10 §3.13).
//
// Links against the UCX built from the vendored release tarball into the scratch sysroot (libucp.so.0,
// libucs.so.0) with -Wl,--no-undefined, and compiles NIXL 1.5.2's public C++ API header (nixl.h needs C++20:
// std::span). libnixl itself is not built in B2 (its meson subprojects download at configure time; task 4), so no
// NIXL symbol is referenced. Linked into a shared object and NEVER executed: the builder has no BlueField device.
#include <nixl.h>
#include <ucp/api/ucp.h>
#include <ucs/type/status.h>

extern "C" {

__attribute__((visibility("default"))) const void *nvstx_ucx_probe_refs[] = {
    reinterpret_cast<const void *>(&ucp_init_version),   // libucp
    reinterpret_cast<const void *>(&ucp_cleanup),        // libucp
    reinterpret_cast<const void *>(&ucs_status_string),  // libucs
};

// The NIXL API types are usable from this translation unit (compile-time only).
__attribute__((visibility("default"))) unsigned long nvstx_nixl_probe_sizeof() {
  return sizeof(nixl_status_t) + sizeof(nixl_mem_t);
}

}  // extern "C"
