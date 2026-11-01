// Fabric shim tests (SEAM-10 §3.24; CT-FFI-37 native half): ABI query and refusal, struct_size checks, the null
// probe, the guard, and the layout numbers. The library under test is reached through dlopen and its one exported
// symbol, the way nv-stx-fabric-sys reaches it. Usage: nvstx_fabric_tests <path to libnvstx_fabric_shim.so>
#include <dlfcn.h>

#include <cstdio>
#include <cstring>
#include <new>
#include <stdexcept>

#include "guard.hpp"
#include "nvstx_fabric_shim.h"

namespace {

int g_checks = 0;
int g_failures = 0;

#define CHECK(cond)                                                    \
  do {                                                                 \
    ++g_checks;                                                        \
    if (!(cond)) {                                                     \
      ++g_failures;                                                    \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    }                                                                  \
  } while (0)

using QueryFn = nvstx_fabric_status_t (*)(uint32_t, uint32_t, const nvstx_fabric_api_v0_t **);

void test_layout() {
  // The SEAM-10 §3.24 layout table (the oracle; the header asserts the same numbers at compile time).
  CHECK(sizeof(nvstx_fabric_build_info_t) == 32);
  CHECK(offsetof(nvstx_fabric_build_info_t, seam_version) == 24);
  CHECK(sizeof(nvstx_fabric_report_t) == 48);
  CHECK(offsetof(nvstx_fabric_report_t, write_emulated) == 40);
  CHECK(offsetof(nvstx_fabric_report_t, reserved) == 42);
  CHECK(sizeof(nvstx_fabric_api_v0_t) == 32);
  CHECK(offsetof(nvstx_fabric_api_v0_t, probe) == 24);
}

void test_query(QueryFn q) {
  const nvstx_fabric_api_v0_t *t = reinterpret_cast<const nvstx_fabric_api_v0_t *>(0x1);
  CHECK(q(1, 0, &t) == NVSTX_FABRIC_E_ABI_MISMATCH);  // wrong major
  CHECK(t == nullptr);                                // and *out is cleared, never left pointing anywhere
  CHECK(q(0, 2, &t) == NVSTX_FABRIC_E_ABI_MISMATCH);  // a minor newer than the shim
  CHECK(q(0, 1, nullptr) == NVSTX_FABRIC_E_INVALID_ARGUMENT);
  CHECK(q(0, 0, &t) == NVSTX_FABRIC_OK);              // an older minor is served
  CHECK(q(0, 1, &t) == NVSTX_FABRIC_OK);
  CHECK(t != nullptr);
  if (t == nullptr) return;
  CHECK(t->struct_size == sizeof(nvstx_fabric_api_v0_t));
  CHECK(t->abi_major == NVSTX_FABRIC_ABI_MAJOR);
  CHECK(t->abi_minor == NVSTX_FABRIC_ABI_MINOR);
  CHECK(t->reserved0 == 0);
  CHECK(t->build_info != nullptr);
  CHECK(t->probe != nullptr);
}

void test_build_info(const nvstx_fabric_api_v0_t *t) {
  CHECK(t->build_info(nullptr) == NVSTX_FABRIC_E_INVALID_ARGUMENT);
  nvstx_fabric_build_info_t b;
  std::memset(&b, 0xAB, sizeof(b));
  b.struct_size = sizeof(b) - 1;  // too small: refused, nothing written past struct_size
  CHECK(t->build_info(&b) == NVSTX_FABRIC_E_INVALID_ARGUMENT);
  CHECK(static_cast<unsigned char>(b.backend[0]) == 0xAB);
  b.struct_size = sizeof(b);
  CHECK(t->build_info(&b) == NVSTX_FABRIC_OK);
  CHECK(b.struct_size == sizeof(b));
  CHECK((b.build_flags & NVSTX_FABRIC_BUILD_NULL_BACKEND) != 0);
  CHECK(std::strcmp(b.backend, "null") == 0);
  CHECK(std::strcmp(b.seam_version, NVSTX_FABRIC_SEAM_VERSION) == 0);
  CHECK(std::strcmp(b.seam_version, "0.5") == 0);
  bool padded = true;  // zero-padded after the NUL
  for (size_t i = std::strlen(b.backend); i < sizeof(b.backend); ++i) padded = padded && b.backend[i] == 0;
  CHECK(padded);
}

void test_null_probe(const nvstx_fabric_api_v0_t *t) {
  CHECK(t->probe(nullptr) == NVSTX_FABRIC_E_INVALID_ARGUMENT);
  nvstx_fabric_report_t r;
  std::memset(&r, 0xCD, sizeof(r));
  r.struct_size = 8;
  CHECK(t->probe(&r) == NVSTX_FABRIC_E_INVALID_ARGUMENT);
  r.struct_size = sizeof(r);
  CHECK(t->probe(&r) == NVSTX_FABRIC_OK);
  CHECK(r.struct_size == sizeof(r));
  CHECK(r.device_count == 0);
  CHECK(r.provider[0] == '\0');
  CHECK(r.write_emulated == NVSTX_FABRIC_EMULATION_UNKNOWN);
  CHECK(r.read_emulated == NVSTX_FABRIC_EMULATION_UNKNOWN);
  bool zero = true;
  for (unsigned char c : r.reserved) zero = zero && c == 0;
  for (size_t i = 0; i < sizeof(r.provider); ++i) zero = zero && r.provider[i] == 0;
  CHECK(zero);
}

void test_guard() {
  // SEAM-10 INV-FFI-01: every exception maps to a status; none escapes.
  CHECK(nvstx_fabric::guard([]() -> nvstx_fabric_status_t { return NVSTX_FABRIC_OK; }) == NVSTX_FABRIC_OK);
  CHECK(nvstx_fabric::guard([]() -> nvstx_fabric_status_t { throw std::bad_alloc(); }) == NVSTX_FABRIC_E_NO_MEMORY);
  CHECK(nvstx_fabric::guard([]() -> nvstx_fabric_status_t { throw std::runtime_error("x"); }) ==
        NVSTX_FABRIC_E_INTERNAL_EXCEPTION);
  CHECK(nvstx_fabric::guard([]() -> nvstx_fabric_status_t { throw 7; }) == NVSTX_FABRIC_E_INTERNAL_EXCEPTION);
  int touched = 0;
  CHECK(NVSTX_FABRIC_GUARD({
          touched = 1;
          return NVSTX_FABRIC_E_NOT_IMPLEMENTED;
        }) == NVSTX_FABRIC_E_NOT_IMPLEMENTED);
  CHECK(touched == 1);
}

}  // namespace

int main(int argc, char **argv) {
  if (argc != 2) {
    std::fprintf(stderr, "usage: %s <libnvstx_fabric_shim.so>\n", argv[0]);
    return 2;
  }
  test_layout();
  test_guard();
  void *lib = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  CHECK(lib != nullptr);
  if (lib == nullptr) {
    std::fprintf(stderr, "dlopen: %s\n", dlerror());
    return 1;
  }
  void *sym = dlsym(lib, "nvstx_fabric_query_api");
  CHECK(sym != nullptr);
  CHECK(dlsym(lib, "_ZN12nvstx_fabric12backend_nameEv") == nullptr);  // internal symbols stay local
  if (sym != nullptr) {
    QueryFn q = reinterpret_cast<QueryFn>(sym);
    test_query(q);
    const nvstx_fabric_api_v0_t *t = nullptr;
    if (q(0, 1, &t) == NVSTX_FABRIC_OK && t != nullptr) {
      test_build_info(t);
      test_null_probe(t);
    } else {
      CHECK(false);
    }
  }
  // Never dlclose (INV-FFI-33), here as in production.
  std::printf("fabric_tests: %d checks, %d failures\n", g_checks, g_failures);
  if (g_checks == 0) return 1;  // a run that checked nothing is not a pass
  return g_failures == 0 ? 0 : 1;
}
