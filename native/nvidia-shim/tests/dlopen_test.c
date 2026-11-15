/* Loads the built shared library the way nv-stx-nvidia-sys will (dlopen + dlsym of the single export), checks that
 * no internal symbol resolves, and drives build_info and a context round trip through the table (SEAM-10 §3.2,
 * §3.6; CT-FFI-01 shape, null build). Usage: nvstx_dlopen_test LIB.so tests/internal_symbols.txt */
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

#include "nvstx_nvidia_shim.h"

typedef nvstx_status_t (*query_fn)(uint16_t, uint16_t, nvstx_api_v1_t *, uint32_t);

/* dlsym of a symbol that must NOT resolve. glibc keeps the failure message in a malloc'd dlerror buffer until it has
 * been returned once and dlerror is called again; LeakSanitizer reported that buffer (24 bytes, allocated in dlsym)
 * on the aarch64 builder's glibc 2.35. Consuming it twice releases it. Harness-only workaround: no shim memory. */
static int resolves(void *lib, const char *name) {
  void *p = dlsym(lib, name);
  (void)dlerror();
  (void)dlerror();
  return p != NULL;
}

static int cases, failures;
#define EXPECT(cond)                                                       \
  do {                                                                     \
    ++cases;                                                               \
    if (!(cond)) {                                                         \
      ++failures;                                                          \
      printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #cond);                \
    }                                                                      \
  } while (0)

int main(int argc, char **argv) {
  if (argc != 3) {
    printf("usage: %s LIB.so INTERNAL_SYMBOLS.txt\n", argv[0]);
    return 2;
  }
  void *lib = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  if (lib == NULL) {
    printf("NO DATA: dlopen failed: %s\n", dlerror());
    return 2;
  }
  /* Paired: the export resolves, the internal C++ symbols do not. */
  void *sym = dlsym(lib, "nvstx_shim_query_api");
  EXPECT(sym != NULL);
  /* Internal symbols (tests/internal_symbols.txt) must not resolve. The paired positive, ctest
   * internal_symbols_defined, proves every name is a real definition in the unit-test archive, so a typo in the list
   * cannot make this check pass vacuously. */
  FILE *names = fopen(argv[2], "r");
  if (names == NULL) {
    printf("NO DATA: cannot open %s\n", argv[2]);
    return 2;
  }
  char line[256];
  int listed = 0;
  while (fgets(line, sizeof line, names) != NULL) {
    line[strcspn(line, "\r\n")] = '\0';
    if (line[0] == '\0') continue;
    ++listed;
    if (resolves(lib, line)) printf("internal symbol resolves: %s\n", line);
    EXPECT(!resolves(lib, line));
  }
  fclose(names);
  EXPECT(listed >= 3);
  if (sym == NULL) {
    printf("dlopen_test cases=%d failures=%d\n", cases, failures);
    return 1;
  }
  query_fn query;
  memcpy(&query, &sym, sizeof query);

  nvstx_api_v1_t api;
  memset(&api, 0, sizeof api);
  EXPECT(query(2, 0, &api, sizeof api) == NVSTX_E_ABI_MISMATCH);
  EXPECT(query(1, 0, &api, sizeof api) == NVSTX_OK);
  EXPECT(api.struct_size == sizeof api);
  EXPECT(api.build_info != NULL && api.ctx_create != NULL && api.debug_snapshot != NULL);

  if (api.build_info != NULL) {
    nvstx_build_info_t bi;
    memset(&bi, 0, sizeof bi);
    bi.hdr.struct_size = sizeof bi;
    EXPECT(api.build_info(&bi, NULL) == NVSTX_OK);
    EXPECT((bi.build_flags & NVSTX_BUILD_NULL_BACKEND) != 0);
    EXPECT(bi.abi_major == 1 && bi.abi_minor == 1); /* ABI 1.1 (S0.9 task 3) */
    EXPECT(strcmp(bi.seam_version, NVSTX_SHIM_SEAM_VERSION) == 0);
  }
  if (api.ctx_create != NULL && api.ctx_destroy != NULL) {
    nvstx_ctx_config_t cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.hdr.struct_size = sizeof cfg;
    cfg.hdr.struct_version = 1;
    cfg.max_devices = 4;
    cfg.max_regions = 4096;
    cfg.max_engines = 32;
    cfg.max_keys = 1024;
    cfg.max_peers = 256;
    cfg.log_ring_entries = 256;
    nvstx_handle_t ctx = {0};
    EXPECT(api.ctx_create(&cfg, &ctx, NULL) == NVSTX_OK);
    EXPECT(ctx.raw != NVSTX_HANDLE_NULL_RAW);
    EXPECT(api.ctx_destroy(ctx, NULL) == NVSTX_OK);
    EXPECT(api.ctx_destroy(ctx, NULL) == NVSTX_E_STALE_HANDLE);
  }
  /* No dlclose: SEAM-10 INV-FFI-33 (the shim is never unloaded). */
  printf("dlopen_test cases=%d failures=%d\n", cases, failures);
  if (cases == 0) return 2;
  return failures == 0 ? 0 : 1;
}
