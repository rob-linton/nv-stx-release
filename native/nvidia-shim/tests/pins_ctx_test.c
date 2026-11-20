/* S0.9 task 4: the UCX process-pin verifier through the real library (NVSTX_UCX_NIXL=ON builds only). Loads the
 * shim the way nv-stx-nvidia-sys does (dlopen, the single export), which loads its DT_NEEDED NIXL and UCX and runs
 * UCX's constructors under this process's environment, then calls ctx_create and checks the outcome.
 *
 * Usage: nvstx_pins_ctx_test LIB.so EXPECT [late-pins]
 *   EXPECT   "ok" (ctx_create succeeds; the context is destroyed again) or "refused:<text>" (ctx_create returns
 *            NVSTX_E_NOT_QUALIFIED with message id 42, ProcessPins, and a message containing <text>)
 *   late-pins  after the dlopen and before ctx_create, copy every NVSTX_TEST_LATE_<NAME>=<value> variable to
 *            <NAME>=<value> with setenv: an environment pinned only after UCX loaded. The harness sets them, never the
 *            shim (the verifier is read-only).
 * Exit 0 when the outcome is the expected one, 1 when not, 2 for NO DATA. */
#define _POSIX_C_SOURCE 200809L /* setenv and environ under -std=c11 */
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nvstx_nvidia_shim.h"

extern char **environ;

typedef nvstx_status_t (*query_fn)(uint16_t, uint16_t, nvstx_api_v1_t *, uint32_t);

#define LATE_PREFIX "NVSTX_TEST_LATE_"
#define MAX_LATE 64

static int apply_late_pins(void) {
  /* Copy first: setenv may move environ while it is being read. */
  static char names[MAX_LATE][128];
  static char values[MAX_LATE][128];
  int n = 0;
  const size_t plen = strlen(LATE_PREFIX);
  for (char **e = environ; *e != NULL; ++e) {
    if (strncmp(*e, LATE_PREFIX, plen) != 0) continue;
    const char *kv = *e + plen;
    const char *eq = strchr(kv, '=');
    if (eq == NULL || n == MAX_LATE || (size_t)(eq - kv) >= sizeof names[0] || strlen(eq + 1) >= sizeof values[0])
      return -1;
    memcpy(names[n], kv, (size_t)(eq - kv));
    names[n][eq - kv] = '\0';
    strcpy(values[n], eq + 1);
    ++n;
  }
  for (int i = 0; i < n; ++i)
    if (setenv(names[i], values[i], 1) != 0) return -1;
  return n;
}

int main(int argc, char **argv) {
  if (argc < 3 || argc > 4) {
    printf("usage: %s LIB.so ok|refused:<text> [late-pins]\n", argv[0]);
    return 2;
  }
  const char *expect = argv[2];
  const int want_ok = strcmp(expect, "ok") == 0;
  if (!want_ok && strncmp(expect, "refused:", 8) != 0) {
    printf("NO DATA: EXPECT must be ok or refused:<text>\n");
    return 2;
  }
  void *lib = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  if (lib == NULL) {
    printf("NO DATA: dlopen failed: %s\n", dlerror());
    return 2;
  }
  if (argc == 4) {
    if (strcmp(argv[3], "late-pins") != 0) {
      printf("NO DATA: unknown option %s\n", argv[3]);
      return 2;
    }
    const int n = apply_late_pins();
    printf("late pins applied after load: %d\n", n);
    if (n <= 0) {
      printf("NO DATA: no " LATE_PREFIX "* variable to apply\n");
      return 2;
    }
  }
  void *sym = dlsym(lib, "nvstx_shim_query_api");
  if (sym == NULL) {
    printf("NO DATA: nvstx_shim_query_api does not resolve\n");
    return 2;
  }
  query_fn query;
  memcpy(&query, &sym, sizeof query);
  nvstx_api_v1_t api;
  memset(&api, 0, sizeof api);
  if (query(1, 0, &api, sizeof api) != NVSTX_OK || api.ctx_create == NULL || api.ctx_destroy == NULL) {
    printf("NO DATA: no v1 table\n");
    return 2;
  }
  nvstx_ctx_config_t cfg;
  memset(&cfg, 0, sizeof cfg);
  cfg.hdr.struct_size = sizeof cfg;
  cfg.hdr.struct_version = 1;
  cfg.max_devices = 4;
  cfg.max_regions = 64;
  cfg.max_engines = 8;
  cfg.max_keys = 8;
  cfg.max_peers = 8;
  cfg.log_ring_entries = 64;
  nvstx_error_detail_t d;
  memset(&d, 0, sizeof d);
  d.struct_size = sizeof d;
  nvstx_handle_t ctx = {0};
  const nvstx_status_t st = api.ctx_create(&cfg, &ctx, &d);
  printf("pins_ctx_test: ctx_create status=%d message_id=%u message=\"%.*s\" expect=\"%s\"\n", (int)st, d.message_id,
         (int)sizeof d.message, d.message, expect);
  int pass;
  if (want_ok) {
    pass = st == NVSTX_OK && api.ctx_destroy(ctx, NULL) == NVSTX_OK;
  } else {
    pass = st == NVSTX_E_NOT_QUALIFIED && d.message_id == 42u && strstr(d.message, expect + 8) != NULL;
  }
  /* No dlclose: SEAM-10 INV-FFI-33. */
  printf("PINS CTX VERDICT=%s\n", pass ? "PASS" : "FAIL");
  return pass ? 0 : 1;
}
