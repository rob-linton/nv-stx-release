/* WP-M0-09 task 2a probe (plan D6): loads a built shim the way nv-stx-nvidia-sys does (dlopen + the single export),
 * enumerates the allowlisted devices and prints their nvstx_dev_info_t and nvstx_engine_caps_t as one JSON object on
 * stdout. Public header only: it sees exactly what a Rust consumer sees. Read-only: dev_open on the DOCA backend binds
 * the discovered device and opens nothing (M0 plan F44); no engine, region or key is created.
 *
 * Usage: nvstx_capability_probe LIB.so [DEVICE ...]   (default allowlist: mlx5_0 mlx5_1 mlx5_2 mlx5_3)
 * Exit: 0 report written; 2 harness failure (load, export, ABI, context) = NO DATA; 3 enumeration or query error
 * (reported in the JSON). Labels: the report is a runtime observation ("runtime_observed"); on fsp01 it is
 * "BF3 development" evidence, on the null backend SIMULATED.
 * S0.9: the report also carries the process's registration budget ("process": RLIMIT_MEMLOCK, locked bytes now,
 * CAP_IPC_LOCK, page size), the input for sizing registered pools under the card's memlock limit (task 2). */
#define _POSIX_C_SOURCE 200809L
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

#include "nvstx_nvidia_shim.h"

typedef nvstx_status_t (*query_fn)(uint16_t, uint16_t, nvstx_api_v1_t *, uint32_t);

/* JSON string: printable ASCII as is (quote and backslash escaped), everything else as \u00XX. */
static void jstr(const char *s, size_t cap) {
  putchar('"');
  for (size_t i = 0; i < cap && s[i] != '\0'; ++i) {
    const unsigned char c = (unsigned char)s[i];
    if (c == '"' || c == '\\') {
      putchar('\\');
      putchar((int)c);
    } else if (c >= 0x20 && c < 0x7f) {
      putchar((int)c);
    } else {
      printf("\\u%04x", (unsigned)c);
    }
  }
  putchar('"');
}

static void hex(const uint8_t *b, size_t n) {
  putchar('"');
  for (size_t i = 0; i < n; ++i) printf("%02x", b[i]);
  putchar('"');
}

static const char *support_name(uint32_t s) {
  switch (s) {
    case NVSTX_SUPPORT_ABSENT: return "ABSENT";
    case NVSTX_SUPPORT_PRESENT: return "PRESENT";
    case NVSTX_SUPPORT_NOT_IMPLEMENTED: return "NOT_IMPLEMENTED";
    case NVSTX_SUPPORT_PROBE_FAILED: return "PROBE_FAILED";
    case NVSTX_SUPPORT_SIMULATED: return "SIMULATED";
    default: return "UNKNOWN";
  }
}

static void detail(const nvstx_detail_t *d) {
  printf("{\"message_id\":%u,\"vendor_code\":%lld,\"message\":", d->message_id, (long long)d->vendor_code);
  jstr(d->message, sizeof d->message);
  putchar('}');
}

/* A fresh error detail: zeroed, struct_size set (§3.5 begins with struct_size). */
static void detail_reset(nvstx_detail_t *d) {
  memset(d, 0, sizeof *d);
  d->struct_size = sizeof *d;
}

/* An rlimit value: "unlimited" for RLIM_INFINITY, null when getrlimit failed, else the byte count. */
static void rlim(int ok, rlim_t v) {
  if (!ok)
    printf("null");
  else if (v == RLIM_INFINITY)
    printf("\"unlimited\"");
  else
    printf("%llu", (unsigned long long)v);
}

/* S0.9 task 2 (registered pools under the memlock limit): read-only facts about this process. A value that cannot be
 * read is null, never 0. CAP_IPC_LOCK (bit 14 of CapEff) lifts RLIMIT_MEMLOCK for the process. */
static void process_budget(void) {
  struct rlimit rl = {0, 0};
  const int ok = getrlimit(RLIMIT_MEMLOCK, &rl) == 0;
  long long locked_kb = -1;
  int cap_ipc_lock = -1;
  FILE *f = fopen("/proc/self/status", "r");
  if (f != NULL) {
    char line[256];
    while (fgets(line, sizeof line, f) != NULL) {
      unsigned long long v = 0;
      if (sscanf(line, "VmLck: %llu kB", &v) == 1) locked_kb = (long long)v;
      if (strncmp(line, "CapEff:", 7) == 0 && sscanf(line + 7, "%llx", &v) == 1) cap_ipc_lock = (int)((v >> 14) & 1u);
    }
    fclose(f);
  }
  const long page = sysconf(_SC_PAGESIZE);
  printf("\"process\":{\"memlock_soft\":");
  rlim(ok, rl.rlim_cur);
  printf(",\"memlock_hard\":");
  rlim(ok, rl.rlim_max);
  if (locked_kb < 0)
    printf(",\"locked_bytes\":null");
  else
    printf(",\"locked_bytes\":%llu", (unsigned long long)locked_kb * 1024ull);
  printf(",\"cap_ipc_lock\":%s", cap_ipc_lock < 0 ? "null" : (cap_ipc_lock ? "true" : "false"));
  if (page <= 0)
    printf(",\"page_size\":null}");
  else
    printf(",\"page_size\":%ld}", page);
}

int main(int argc, char **argv) {
  if (argc < 2) {
    fprintf(stderr, "usage: %s LIB.so [DEVICE ...]\n", argv[0]);
    return 2;
  }
  static const char *const kDefault[] = {"mlx5_0", "mlx5_1", "mlx5_2", "mlx5_3"};
  nvstx_name_t allow[16];
  uint32_t n_allow = 0;
  memset(allow, 0, sizeof allow);
  if (argc > 2) {
    if (argc - 2 > 16) {
      fprintf(stderr, "NO DATA: at most 16 device names\n");
      return 2;
    }
    for (int i = 2; i < argc; ++i) {
      if (strlen(argv[i]) >= sizeof allow[0].name) {
        fprintf(stderr, "NO DATA: device name too long: %s\n", argv[i]);
        return 2;
      }
      memcpy(allow[n_allow++].name, argv[i], strlen(argv[i]) + 1);
    }
  } else {
    for (uint32_t i = 0; i < 4; ++i) memcpy(allow[n_allow++].name, kDefault[i], strlen(kDefault[i]) + 1);
  }

  void *lib = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  if (lib == NULL) {
    fprintf(stderr, "NO DATA: dlopen failed: %s\n", dlerror());
    return 2;
  }
  void *sym = dlsym(lib, "nvstx_shim_query_api");
  if (sym == NULL) {
    fprintf(stderr, "NO DATA: nvstx_shim_query_api not exported\n");
    return 2;
  }
  query_fn query;
  memcpy(&query, &sym, sizeof query);
  nvstx_api_v1_t api;
  memset(&api, 0, sizeof api);
  if (query(1, 0, &api, sizeof api) != NVSTX_OK || api.build_info == NULL || api.ctx_create == NULL ||
      api.dev_enumerate == NULL || api.dev_open == NULL || api.dev_capabilities == NULL) {
    fprintf(stderr, "NO DATA: ABI 1.0 table not available\n");
    return 2;
  }
  nvstx_detail_t d;
  detail_reset(&d);
  nvstx_build_info_t b;
  memset(&b, 0, sizeof b);
  b.hdr.struct_size = sizeof b;
  b.hdr.struct_version = 1;
  if (api.build_info(&b, &d) != NVSTX_OK) {
    fprintf(stderr, "NO DATA: build_info failed\n");
    return 2;
  }
  nvstx_ctx_config_t cfg;
  memset(&cfg, 0, sizeof cfg);
  cfg.hdr.struct_size = sizeof cfg;
  cfg.hdr.struct_version = 1;
  cfg.max_devices = 4;
  cfg.max_regions = 16;
  cfg.max_engines = 8;
  cfg.max_keys = 1;
  cfg.max_peers = 1;
  cfg.log_ring_entries = 64;
  nvstx_handle_t ctx = {0};
  if (api.ctx_create(&cfg, &ctx, &d) != NVSTX_OK) {
    fprintf(stderr, "NO DATA: ctx_create failed: %.*s\n", (int)sizeof d.message, d.message);
    return 2;
  }

  int rc = 0;
  printf("{\"schema\":\"nv-stx.wp-m0-09.task2a.capability-probe/1\",\"claim_class\":\"runtime_observed\",");
  printf("\"build\":{\"abi\":\"%u.%u\",\"build_flags\":%u,\"null_backend\":%s,\"seam_version\":", b.abi_major,
         b.abi_minor, b.build_flags, (b.build_flags & NVSTX_BUILD_NULL_BACKEND) ? "true" : "false");
  jstr(b.seam_version, sizeof b.seam_version);
  printf(",\"vendor_profile\":");
  jstr(b.vendor_profile, sizeof b.vendor_profile);
  printf(",\"vendor_pins_digest\":");
  hex(b.vendor_pins_digest, sizeof b.vendor_pins_digest);
  printf(",\"tree_digest\":");
  hex(b.tree_digest, sizeof b.tree_digest);
  printf("},");
  process_budget();
  printf(",\"allowlist\":[");
  for (uint32_t i = 0; i < n_allow; ++i) {
    if (i) putchar(',');
    jstr(allow[i].name, sizeof allow[i].name);
  }
  printf("],");

  nvstx_dev_info_t info[16];
  uint32_t n = 0;
  detail_reset(&d);
  const nvstx_status_t es = api.dev_enumerate(ctx, allow, n_allow, info, 16, &n, &d);
  printf("\"enumerate\":{\"status\":%d,\"detail\":", es);
  detail(&d);
  printf("},\"devices\":[");
  if (es != NVSTX_OK) {
    n = 0;
    rc = 3;
  }
  for (uint32_t i = 0; i < n; ++i) {
    if (i) putchar(',');
    printf("{\"name\":");
    jstr(info[i].name, sizeof info[i].name);
    printf(",\"pci_bdf\":");
    jstr(info[i].pci_bdf, sizeof info[i].pci_bdf);
    printf(",\"fw_version\":");
    jstr(info[i].fw_version, sizeof info[i].fw_version);
    printf(",\"psid\":");
    jstr(info[i].psid, sizeof info[i].psid);
    printf(",\"part_number\":");
    jstr(info[i].part_number, sizeof info[i].part_number);
    printf(",\"link_layer\":%u,", info[i].link_layer);
    nvstx_name_t nm;
    memset(&nm, 0, sizeof nm);
    memcpy(nm.name, info[i].name, sizeof nm.name);
    nm.name[sizeof nm.name - 1] = '\0';
    nvstx_handle_t dev = {0};
    detail_reset(&d);
    const nvstx_status_t os = api.dev_open(ctx, &nm, 0, &dev, &d);
    printf("\"open\":{\"status\":%d,\"detail\":", os);
    detail(&d);
    printf("},\"engines\":[");
    if (os == NVSTX_OK) {
      nvstx_engine_caps_t caps[8];
      uint32_t nc = 0;
      detail_reset(&d);
      const nvstx_status_t cs = api.dev_capabilities(dev, caps, 8, &nc, &d);
      if (cs != NVSTX_OK) {
        rc = 3;
        nc = 0;
      }
      for (uint32_t k = 0; k < nc && k < 8; ++k) {
        const nvstx_engine_caps_t *c = &caps[k];
        if (k) putchar(',');
        printf("{\"engine_kind\":%u,\"support\":\"%s\",\"directions\":%u,\"algorithms\":%llu,"
               "\"max_task_bytes\":%llu,\"max_sge\":%u,\"max_outstanding\":%u,\"max_ec_k\":%u,\"max_ec_m\":%u,"
               "\"min_alignment\":%u,\"block_size_multiple\":%u,\"max_token_len\":%u,\"max_aad_len\":%u,"
               "\"limit_source\":%u,\"plaintext_exposure\":%u,\"vendor_lib_version\":",
               c->engine_kind, support_name(c->support), c->directions, (unsigned long long)c->algorithms,
               (unsigned long long)c->max_task_bytes, c->max_sge, c->max_outstanding, c->max_ec_k, c->max_ec_m,
               c->min_alignment, c->block_size_multiple, c->max_token_len, c->max_aad_len, c->limit_source,
               c->plaintext_exposure);
        jstr(c->vendor_lib_version, sizeof c->vendor_lib_version);
        putchar('}');
      }
      if (api.dev_close != NULL) (void)api.dev_close(dev, NULL);
    } else {
      rc = 3;
    }
    printf("]}");
  }
  printf("]}\n");
  if (api.ctx_destroy != NULL) (void)api.ctx_destroy(ctx, NULL);
  /* No dlclose: the shim is never unloaded (SEAM-10 INV-FFI-33). */
  return rc;
}
