/* nvstx_nvidia_shim.h: nv-stx NVIDIA native adapter C ABI, version 1.1 (SEAM-10, document version 0.1).
 *
 * ABI 1.1 (S0.9 task 3, additive under the §3.3 struct growth rule): nvstx_engine_config_t grows from 32 to 56 bytes
 * with the cuObject server endpoint, and nvstx_engine_caps_t.limit_source gets named bits. A 1.0 caller (struct_size
 * 32) is still accepted for every engine except CUOBJ_SERVER, which needs the endpoint.
 *
 * Normative text: PLANS/architecture/seams/SEAM-10-native-ffi.md §3.3-§3.8, §3.12, §3.13. This header is C11
 * using only <stdint.h> and <stddef.h>; it never includes a vendor header, so Rust bindings do not depend on vendor
 * headers (§3.3). Fixed-width integers only, no bool and no C enum in structs, explicit reserved padding, and a
 * static size assertion for every struct. Layouts the seam states are asserted here; layouts it does not state
 * (offsets inside nvstx_dev_info_t, nvstx_engine_caps_t, nvstx_op_params_t and the padding of nvstx_api_v1_t) are
 * [PROPOSED here] and listed for the SEAM-10 freeze change (WP-M0-09 task 7, golden
 * schemas/ffi/nvstx-shim-abi.v1.layout.json). Single target: aarch64-unknown-linux-gnu, LP64, little endian.
 */
#ifndef NVSTX_NVIDIA_SHIM_H
#define NVSTX_NVIDIA_SHIM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
#define NVSTX_NOEXCEPT noexcept
#define NVSTX_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
extern "C" {
#else
#define NVSTX_NOEXCEPT
#define NVSTX_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif

#define NVSTX_EXPORT __attribute__((visibility("default")))

/* SEAM-10 §3.6: ABI version and the seam document version (diagnostic only, §3.2 step 4). */
#define NVSTX_SHIM_ABI_MAJOR 1u
#define NVSTX_SHIM_ABI_MINOR 1u
#define NVSTX_SHIM_SEAM_VERSION "1.0"

/* ---- §3.3, §3.5 shared conventions (0.7): the status type and values, vendor component ids, nvstx_hdr_t and
 * nvstx_error_detail_t live in native/include/nvstx_common.h, which the SEAM-16 provider C ABI includes too. The
 * include is relative to this header, so no build needs another include path. ---- */
#include "../../include/nvstx_common.h"

/* §3.13 build flags (nvstx_build_info_t.build_flags). Production admission rejects FAULT_INJECTION, NULL_BACKEND
 * and SANITIZER builds (§3.2 step 4, §3.19). */
#define NVSTX_BUILD_FAULT_INJECTION 0x1u
#define NVSTX_BUILD_NULL_BACKEND    0x2u
#define NVSTX_BUILD_SANITIZER       0x4u
#define NVSTX_BUILD_DEBUG           0x8u

/* ---- §3.4 handles: values, not pointers. raw = kind(8) | slot(24) | generation(32); raw == 0 is NULL ---- */
typedef struct nvstx_handle {
  uint64_t raw;
} nvstx_handle_t;
NVSTX_STATIC_ASSERT(sizeof(nvstx_handle_t) == 8, "nvstx_handle_t is 8 bytes (SEAM-10 §3.4)");
#define NVSTX_HANDLE_NULL_RAW 0ull
#define NVSTX_HK_CTX    0x01u
#define NVSTX_HK_DEV    0x02u
#define NVSTX_HK_REGION 0x03u
#define NVSTX_HK_ENGINE 0x04u
#define NVSTX_HK_TASK   0x05u
#define NVSTX_HK_KEY    0x06u
#define NVSTX_HK_PEER   0x07u
#define NVSTX_HK_DOMAIN 0x08u /* reserved: no function in ABI v1.0 (OD-FFI-20) */

/* ---- §3.6 auxiliary structs ---- */
typedef struct nvstx_name {
  char name[32]; /* NUL-terminated device name such as mlx5_0 */
} nvstx_name_t;
NVSTX_STATIC_ASSERT(sizeof(nvstx_name_t) == 32, "nvstx_name_t is 32 bytes (SEAM-10 §3.6)");

#define NVSTX_CTX_DEVELOPMENT_MODE 0x1u
typedef struct nvstx_ctx_config {
  nvstx_hdr_t hdr;           /*  0 */
  uint32_t flags;            /* 16  NVSTX_CTX_DEVELOPMENT_MODE */
  uint32_t max_devices;      /* 20  default 4 */
  uint32_t max_regions;      /* 24  default 4096 */
  uint32_t max_engines;      /* 28  default 32 */
  uint32_t max_keys;         /* 32  default 1024 */
  uint32_t max_peers;        /* 36  default 256 */
  uint32_t log_ring_entries; /* 40  default 256 */
  uint32_t reserved;         /* 44  zero */
  uint64_t fault_seed;       /* 48  honoured only in FAULT_INJECTION builds */
} nvstx_ctx_config_t;
NVSTX_STATIC_ASSERT(sizeof(nvstx_ctx_config_t) == 56, "nvstx_ctx_config_t is 56 bytes (SEAM-10 §3.6)");
NVSTX_STATIC_ASSERT(offsetof(nvstx_ctx_config_t, fault_seed) == 48, "fault_seed at offset 48 (SEAM-10 §3.6)");

#define NVSTX_NIXL_BACKEND_UCX 1u
/* ABI 1.1: endpoint_family values. CUOBJ_SERVER needs IPV4 or IPV6; every other engine ignores the endpoint. */
#define NVSTX_ENDPOINT_NONE 0u
#define NVSTX_ENDPOINT_IPV4 4u
#define NVSTX_ENDPOINT_IPV6 6u
/* The ABI 1.0 size of nvstx_engine_config_t: the smallest struct_size the shim accepts (§3.3). */
#define NVSTX_ENGINE_CONFIG_SIZE_V1_0 32u
typedef struct nvstx_engine_config {
  nvstx_hdr_t hdr;           /*  0 */
  uint32_t max_outstanding;  /* 16  default 256, clamped to the discovered limit */
  uint32_t completion_ring;  /* 20  equal to max_outstanding */
  uint32_t backend_id;       /* 24  required for NIXL; 0 is rejected */
  uint32_t flags;            /* 28  no bits in v1.0; must be 0 */
  /* ABI 1.1, read only when hdr.struct_size >= 56: the cuObject server endpoint (cuObjServer ip and port). */
  uint16_t endpoint_family;  /* 32  NVSTX_ENDPOINT_* */
  uint16_t endpoint_port;    /* 34  host byte order, nonzero for CUOBJ_SERVER */
  uint32_t reserved1;        /* 36  zero */
  uint8_t endpoint_addr[16]; /* 40  network byte order: IPV4 in bytes 0..3 (12..15 zero), IPV6 all 16 */
} nvstx_engine_config_t;
NVSTX_STATIC_ASSERT(sizeof(nvstx_engine_config_t) == 56, "nvstx_engine_config_t is 56 bytes (ABI 1.1)");
NVSTX_STATIC_ASSERT(offsetof(nvstx_engine_config_t, endpoint_family) == NVSTX_ENGINE_CONFIG_SIZE_V1_0,
                    "the ABI 1.1 fields start at the ABI 1.0 size (additive growth, SEAM-10 §3.3)");
NVSTX_STATIC_ASSERT(offsetof(nvstx_engine_config_t, endpoint_port) == 34, "endpoint_port at offset 34 (ABI 1.1)");
NVSTX_STATIC_ASSERT(offsetof(nvstx_engine_config_t, reserved1) == 36, "reserved1 at offset 36 (ABI 1.1)");
NVSTX_STATIC_ASSERT(offsetof(nvstx_engine_config_t, endpoint_addr) == 40, "endpoint_addr at offset 40 (ABI 1.1)");

#define NVSTX_FENCE_FENCED   1u
#define NVSTX_FENCE_UNPROVEN 2u
typedef struct nvstx_fence_result {
  nvstx_hdr_t hdr;            /*  0 */
  uint32_t outcome;           /* 16  NVSTX_FENCE_* */
  uint32_t tasks_synthesized; /* 20 */
  uint64_t quarantined_bytes; /* 24 */
  uint64_t reserved;          /* 32 */
} nvstx_fence_result_t;
NVSTX_STATIC_ASSERT(sizeof(nvstx_fence_result_t) == 40, "nvstx_fence_result_t is 40 bytes (SEAM-10 §3.6)");

#define NVSTX_UNIT_BYTES   1u
#define NVSTX_UNIT_PACKETS 2u
#define NVSTX_UNIT_EVENTS  3u
#define NVSTX_UNIT_TASKS   4u
#define NVSTX_CTR_MONOTONIC  0x1u
#define NVSTX_CTR_GAUGE      0x2u
#define NVSTX_CTR_RESET_SEEN 0x4u
typedef struct nvstx_counter {
  uint32_t id;       /*  0 */
  uint32_t unit;     /*  4  NVSTX_UNIT_* */
  uint64_t value;    /*  8 */
  uint32_t flags;    /* 16  NVSTX_CTR_* */
  uint32_t reserved; /* 20 */
} nvstx_counter_t;
NVSTX_STATIC_ASSERT(sizeof(nvstx_counter_t) == 24, "nvstx_counter_t is 24 bytes (SEAM-10 §3.6)");

typedef struct nvstx_log_record { /* begins with struct_size (§3.3 exception) */
  uint32_t struct_size; /*  0 */
  uint32_t level;       /*  4 */
  uint32_t component;   /*  8  NVSTX_VC_* */
  uint32_t message_id;  /* 12 */
  uint64_t seq;         /* 16  gaps mean ring overflow */
  char     text[136];   /* 24  scrubbed: no addresses, keys, tokens */
} nvstx_log_record_t;
NVSTX_STATIC_ASSERT(sizeof(nvstx_log_record_t) == 160, "nvstx_log_record_t is 160 bytes (SEAM-10 §3.6)");

typedef struct nvstx_build_info {
  nvstx_hdr_t hdr;               /*   0 */
  uint16_t abi_major;            /*  16 */
  uint16_t abi_minor;            /*  18 */
  uint32_t build_flags;          /*  20  NVSTX_BUILD_* */
  uint8_t  tree_digest[32];      /*  24  git tree digest of native/nvidia-shim */
  uint8_t  vendor_pins_digest[32]; /* 56 */
  char     seam_version[8];      /*  88  diagnostic only (§3.2 step 4) */
  char     vendor_profile[64];   /*  96 */
  char     compiler[48];         /* 160 */
  uint8_t  reserved[48];         /* 208  zero */
} nvstx_build_info_t;
NVSTX_STATIC_ASSERT(sizeof(nvstx_build_info_t) == 256, "nvstx_build_info_t is 256 bytes (SEAM-10 §3.6)");

/* ---- §3.12 discovery structs (field order from §3.12; offsets [PROPOSED here]) ---- */
#define NVSTX_LINK_UNKNOWN 0u
#define NVSTX_LINK_ETH     1u
#define NVSTX_LINK_IB      2u
typedef struct nvstx_dev_info {
  nvstx_hdr_t hdr;      /*   0 */
  char name[32];        /*  16 */
  char pci_bdf[16];     /*  48 */
  char fw_version[32];  /*  64  empty string = unavailable, never guessed */
  char psid[32];        /*  96 */
  char part_number[32]; /* 128 */
  uint32_t link_layer;  /* 160  NVSTX_LINK_* */
  uint32_t flags;       /* 164 */
  uint8_t reserved[24]; /* 168 */
} nvstx_dev_info_t;
NVSTX_STATIC_ASSERT(sizeof(nvstx_dev_info_t) == 192, "nvstx_dev_info_t is 192 bytes (SEAM-10 §3.12)");

#define NVSTX_SUPPORT_ABSENT          0u
#define NVSTX_SUPPORT_PRESENT         1u
#define NVSTX_SUPPORT_NOT_IMPLEMENTED 2u
#define NVSTX_SUPPORT_PROBE_FAILED    3u
#define NVSTX_SUPPORT_SIMULATED       4u
#define NVSTX_EXPOSURE_ORDINARY_DEVICE_MEMORY 1u
/* nvstx_engine_caps_t.directions bits, in the §3.12 order (WP-M0-09 task 2a; [PROPOSED here], change item S17) */
#define NVSTX_DIR_ENCODE     0x001u
#define NVSTX_DIR_DECODE     0x002u
#define NVSTX_DIR_ENCRYPT    0x004u
#define NVSTX_DIR_DECRYPT    0x008u
#define NVSTX_DIR_COMPRESS   0x010u
#define NVSTX_DIR_DECOMPRESS 0x020u
#define NVSTX_DIR_READ       0x040u
#define NVSTX_DIR_WRITE      0x080u
#define NVSTX_DIR_PULL       0x100u
#define NVSTX_DIR_PUSH       0x200u
typedef struct nvstx_engine_caps {
  nvstx_hdr_t hdr;              /*   0 */
  uint32_t engine_kind;         /*  16  §3.7 values */
  uint32_t support;             /*  20  NVSTX_SUPPORT_* */
  uint32_t directions;          /*  24  bitmask */
  uint32_t reserved0;           /*  28  zero */
  uint64_t algorithms;          /*  32  LZ4=bit0, DEFLATE=bit1, AES256_GCM=bit8, EC_MATRIX_<n>=bit16+n */
  uint64_t max_task_bytes;      /*  40 */
  uint32_t max_sge;             /*  48 */
  uint32_t max_outstanding;     /*  52 */
  uint16_t max_ec_k;            /*  56 */
  uint16_t max_ec_m;            /*  58 */
  uint32_t min_alignment;       /*  60 */
  uint32_t block_size_multiple; /*  64 */
  uint32_t max_token_len;       /*  68  cuObject only */
  uint32_t max_aad_len;         /*  72  AES-GCM only */
  uint32_t limit_source;        /*  76  bitmask: limit taken from vendor-pins.toml */
  uint32_t plaintext_exposure;  /*  80  NVSTX_EXPOSURE_* */
  char vendor_lib_version[32];  /*  84 */
  uint32_t reserved1;           /* 116  zero */
} nvstx_engine_caps_t;
NVSTX_STATIC_ASSERT(sizeof(nvstx_engine_caps_t) == 120, "nvstx_engine_caps_t is 120 bytes [PROPOSED here]");
/* ABI 1.1: nvstx_engine_caps_t.limit_source bits, one per limit field in struct order (§3.12: bit set = the value is
 * taken from the pinned vendor-pins.toml profile, not queried from the vendor library). */
#define NVSTX_LIMIT_SRC_MAX_TASK_BYTES      0x001u
#define NVSTX_LIMIT_SRC_MAX_SGE             0x002u
#define NVSTX_LIMIT_SRC_MAX_OUTSTANDING     0x004u
#define NVSTX_LIMIT_SRC_MAX_EC_K            0x008u
#define NVSTX_LIMIT_SRC_MAX_EC_M            0x010u
#define NVSTX_LIMIT_SRC_MIN_ALIGNMENT       0x020u
#define NVSTX_LIMIT_SRC_BLOCK_SIZE_MULTIPLE 0x040u
#define NVSTX_LIMIT_SRC_MAX_TOKEN_LEN       0x080u
#define NVSTX_LIMIT_SRC_MAX_AAD_LEN         0x100u

/* ---- §3.7 operation catalogue ---- */
#define NVSTX_ENGINE_DOCA_EC       1u
#define NVSTX_ENGINE_DOCA_COMPRESS 2u
#define NVSTX_ENGINE_DOCA_AES_GCM  3u
#define NVSTX_ENGINE_DOCA_DMA      4u
#define NVSTX_ENGINE_DOCA_RDMA     5u /* reserved: NOT_IMPLEMENTED */
#define NVSTX_ENGINE_NIXL          6u
#define NVSTX_ENGINE_CUOBJ_SERVER  7u
#define NVSTX_ENGINE_DOCA_SHA      8u /* reserved: NOT_IMPLEMENTED */
#define NVSTX_OP_EC_ENCODE    0x0101u
#define NVSTX_OP_EC_DECODE    0x0102u
#define NVSTX_OP_DECOMPRESS   0x0201u
#define NVSTX_OP_COMPRESS     0x0202u
#define NVSTX_OP_AEAD_ENCRYPT 0x0301u
#define NVSTX_OP_AEAD_DECRYPT 0x0302u
#define NVSTX_OP_DMA_COPY     0x0401u
#define NVSTX_OP_XFER_WRITE   0x0601u
#define NVSTX_OP_XFER_READ    0x0602u
#define NVSTX_OP_CUOBJ_PULL   0x0701u
#define NVSTX_OP_CUOBJ_PUSH   0x0702u
#define NVSTX_CODEC_LZ4     1u
#define NVSTX_CODEC_DEFLATE 2u
#define NVSTX_ALG_AES256_GCM 1u
#define NVSTX_ACCESS_LOCAL_READ   0x1u
#define NVSTX_ACCESS_LOCAL_WRITE  0x2u
#define NVSTX_ACCESS_REMOTE_READ  0x4u
#define NVSTX_ACCESS_REMOTE_WRITE 0x8u
#define NVSTX_FENCE_MODE_DRAIN 1u
#define NVSTX_FENCE_MODE_STOP  2u

typedef struct nvstx_range { /* §3.3 exception: no header */
  nvstx_handle_t region; /*  0 */
  uint64_t offset;       /*  8  bytes from region start */
  uint64_t length;       /* 16  bytes, > 0 */
} nvstx_range_t;
NVSTX_STATIC_ASSERT(sizeof(nvstx_range_t) == 24, "nvstx_range_t is 24 bytes (SEAM-10 §3.7)");

/* Per-engine parameter blocks (field lists from §3.7; offsets [PROPOSED here]). */
typedef struct nvstx_params_ec {
  uint16_t k, m;         /*  0,  2 */
  uint32_t block_size;   /*  4 */
  uint32_t matrix_kind;  /*  8 */
  uint32_t reserved;     /* 12 */
  uint64_t present_mask; /* 16 */
  uint64_t target_mask;  /* 24 */
} nvstx_params_ec_t;
NVSTX_STATIC_ASSERT(sizeof(nvstx_params_ec_t) == 32, "EC params are 32 bytes (SEAM-10 §3.7)");
typedef struct nvstx_params_compress {
  uint32_t codec;        /* 0  NVSTX_CODEC_* */
  uint32_t reserved;     /* 4 */
  uint64_t expected_out; /* 8 */
} nvstx_params_compress_t;
NVSTX_STATIC_ASSERT(sizeof(nvstx_params_compress_t) == 16, "compress params are 16 bytes");
typedef struct nvstx_params_aead {
  const uint8_t *aad;    /*  0  valid only for the submit call; the shim copies it */
  uint32_t aad_len;      /*  8 */
  uint32_t reserved;     /* 12 */
  uint8_t  iv[12];       /* 16 */
  uint8_t  tag_in[16];   /* 28 */
  uint32_t reserved2;    /* 44  explicit tail padding */
} nvstx_params_aead_t;
NVSTX_STATIC_ASSERT(sizeof(nvstx_params_aead_t) == 48, "AES-GCM params are 48 bytes (SEAM-10 §3.7)");
typedef struct nvstx_params_nixl {
  const uint8_t *remote_blob; /*  0  the remote side's export envelope (§3.16) */
  uint32_t remote_blob_len;   /*  8 */
  uint32_t reserved;          /* 12 */
  uint64_t remote_offset;     /* 16 */
} nvstx_params_nixl_t;
NVSTX_STATIC_ASSERT(sizeof(nvstx_params_nixl_t) == 24, "NIXL params are 24 bytes");
typedef struct nvstx_params_cuobj {
  const uint8_t *token;   /*  0  x-amz-rdma-token bytes, opaque to Rust */
  uint32_t token_len;     /*  8 */
  uint32_t reserved;      /* 12 */
  uint64_t remote_offset; /* 16 */
  uint64_t length;        /* 24 */
} nvstx_params_cuobj_t;
NVSTX_STATIC_ASSERT(sizeof(nvstx_params_cuobj_t) == 32, "cuObject params are 32 bytes");

typedef union nvstx_op_params {
  nvstx_params_ec_t       ec;
  nvstx_params_compress_t compress;
  nvstx_params_aead_t     aead;
  nvstx_params_nixl_t     nixl;
  nvstx_params_cuobj_t    cuobj;
  uint8_t                 raw[192]; /* unused bytes are reserved and zero */
} nvstx_op_params_t;
NVSTX_STATIC_ASSERT(sizeof(nvstx_op_params_t) == 192, "nvstx_op_params_t is 192 bytes (SEAM-10 §3.7)");

#define NVSTX_OPF_IN_PLACE 0x1u
typedef struct nvstx_op {
  nvstx_hdr_t hdr;          /*   0 */
  uint32_t op_kind;         /*  16 */
  uint32_t op_flags;        /*  20 */
  uint64_t correlation_id;  /*  24  echoed in the completion */
  uint64_t owner_tag;       /*  32  must equal every region/key/peer owner tag */
  nvstx_handle_t key;       /*  40  AES-GCM only, else NULL */
  nvstx_handle_t peer;      /*  48  NIXL only, else NULL */
  const nvstx_range_t *src; /*  56 */
  const nvstx_range_t *dst; /*  64 */
  uint32_t n_src;           /*  72 */
  uint32_t n_dst;           /*  76 */
  nvstx_op_params_t params; /*  80 */
} nvstx_op_t;
NVSTX_STATIC_ASSERT(sizeof(nvstx_op_t) == 272, "nvstx_op_t is 272 bytes (SEAM-10 §3.7)");
NVSTX_STATIC_ASSERT(offsetof(nvstx_op_t, params) == 80, "params at offset 80 (SEAM-10 §3.7)");

/* ---- §3.8 completion contract ---- */
#define NVSTX_CF_QUIESCED    0x1u /* device can never again access any range of this task */
#define NVSTX_CF_NOT_STARTED 0x2u /* cancelled before reaching the device */
#define NVSTX_CF_SYNTHESIZED 0x4u /* produced by a fence, not by the vendor */
typedef struct nvstx_completion { /* begins with struct_size (§3.3 exception) */
  uint32_t struct_size;      /*  0 */
  uint32_t struct_version;   /*  4 */
  nvstx_handle_t task;       /*  8  stale once returned */
  uint64_t correlation_id;   /* 16 */
  int32_t  status;           /* 24  nvstx_status_t */
  uint32_t flags;            /* 28  NVSTX_CF_* */
  int64_t  vendor_code;      /* 32 */
  uint32_t vendor_component; /* 40 */
  uint32_t reserved0;        /* 44 */
  uint64_t bytes_out;        /* 48  bytes produced/transferred */
  uint64_t reserved1;        /* 56  explicit padding, zero */
  uint8_t  tag[16];          /* 64  AEAD_ENCRYPT output tag; zero otherwise */
} nvstx_completion_t;
NVSTX_STATIC_ASSERT(sizeof(nvstx_completion_t) == 80, "nvstx_completion_t is 80 bytes (SEAM-10 §3.8)");
NVSTX_STATIC_ASSERT(offsetof(nvstx_completion_t, bytes_out) == 48, "bytes_out at offset 48 (SEAM-10 §3.8)");

/* ---- §3.6 function table, ABI v1.0. Every member takes a trailing nullable nvstx_error_detail_t* ---- */
typedef nvstx_error_detail_t nvstx_detail_t;
typedef struct nvstx_api_v1 { /* begins with struct_size (§3.3 exception) */
  uint32_t struct_size; /* 0  bytes the shim wrote; members beyond it are absent */
  uint32_t reserved;    /* 4  zero [PROPOSED here: explicit padding before the first pointer] */
  nvstx_status_t (*build_info)(nvstx_build_info_t *out, nvstx_detail_t *d) NVSTX_NOEXCEPT;
  nvstx_status_t (*ctx_create)(const nvstx_ctx_config_t *cfg, nvstx_handle_t *out_ctx, nvstx_detail_t *d) NVSTX_NOEXCEPT;
  nvstx_status_t (*ctx_destroy)(nvstx_handle_t ctx, nvstx_detail_t *d) NVSTX_NOEXCEPT;
  nvstx_status_t (*dev_enumerate)(nvstx_handle_t ctx, const nvstx_name_t *allow, uint32_t n_allow,
                                  nvstx_dev_info_t *out, uint32_t cap, uint32_t *n_out, nvstx_detail_t *d) NVSTX_NOEXCEPT;
  nvstx_status_t (*dev_open)(nvstx_handle_t ctx, const nvstx_name_t *name, uint64_t flags, nvstx_handle_t *out_dev,
                             nvstx_detail_t *d) NVSTX_NOEXCEPT;
  nvstx_status_t (*dev_capabilities)(nvstx_handle_t dev, nvstx_engine_caps_t *out, uint32_t cap, uint32_t *n_out,
                                     nvstx_detail_t *d) NVSTX_NOEXCEPT;
  nvstx_status_t (*dev_counters)(nvstx_handle_t dev, nvstx_counter_t *out, uint32_t cap, uint32_t *n_out,
                                 nvstx_detail_t *d) NVSTX_NOEXCEPT;
  nvstx_status_t (*dev_fence)(nvstx_handle_t dev, nvstx_fence_result_t *out, nvstx_detail_t *d) NVSTX_NOEXCEPT;
  nvstx_status_t (*dev_close)(nvstx_handle_t dev, nvstx_detail_t *d) NVSTX_NOEXCEPT;
  nvstx_status_t (*region_register)(nvstx_handle_t dev, void *addr, uint64_t len, uint32_t access, uint64_t owner_tag,
                                    nvstx_handle_t *out_region, nvstx_detail_t *d) NVSTX_NOEXCEPT;
  nvstx_status_t (*region_deregister)(nvstx_handle_t region, nvstx_detail_t *d) NVSTX_NOEXCEPT;
  nvstx_status_t (*region_rekey)(nvstx_handle_t region, nvstx_detail_t *d) NVSTX_NOEXCEPT;
  nvstx_status_t (*region_relabel)(nvstx_handle_t region, uint64_t new_owner_tag, nvstx_detail_t *d) NVSTX_NOEXCEPT;
  nvstx_status_t (*region_export)(nvstx_handle_t region, uint32_t engine_kind, uint8_t *out, uint32_t cap,
                                  uint32_t *len, nvstx_detail_t *d) NVSTX_NOEXCEPT;
  nvstx_status_t (*key_create)(nvstx_handle_t dev, uint32_t alg, const uint8_t *key, uint32_t key_len,
                               uint64_t owner_tag, nvstx_handle_t *out_key, nvstx_detail_t *d) NVSTX_NOEXCEPT;
  nvstx_status_t (*key_destroy)(nvstx_handle_t key, nvstx_detail_t *d) NVSTX_NOEXCEPT;
  nvstx_status_t (*engine_open)(nvstx_handle_t dev, uint32_t engine_kind, const nvstx_engine_config_t *cfg,
                                nvstx_handle_t *out_engine, nvstx_detail_t *d) NVSTX_NOEXCEPT;
  nvstx_status_t (*engine_close)(nvstx_handle_t engine, nvstx_detail_t *d) NVSTX_NOEXCEPT;
  nvstx_status_t (*peer_load)(nvstx_handle_t engine, const uint8_t *blob, uint32_t len, uint64_t owner_tag,
                              nvstx_handle_t *out_peer, nvstx_detail_t *d) NVSTX_NOEXCEPT;
  nvstx_status_t (*peer_unload)(nvstx_handle_t peer, nvstx_detail_t *d) NVSTX_NOEXCEPT;
  nvstx_status_t (*submit)(nvstx_handle_t engine, const nvstx_op_t *op, nvstx_handle_t *out_task,
                           nvstx_detail_t *d) NVSTX_NOEXCEPT;
  nvstx_status_t (*poll)(nvstx_handle_t engine, nvstx_completion_t *out, uint32_t cap, uint32_t *n_out,
                         nvstx_detail_t *d) NVSTX_NOEXCEPT;
  nvstx_status_t (*event_fd)(nvstx_handle_t engine, int32_t *out_fd, nvstx_detail_t *d) NVSTX_NOEXCEPT;
  nvstx_status_t (*cancel)(nvstx_handle_t task, nvstx_detail_t *d) NVSTX_NOEXCEPT;
  nvstx_status_t (*engine_fence)(nvstx_handle_t engine, uint32_t mode, nvstx_fence_result_t *out,
                                 nvstx_detail_t *d) NVSTX_NOEXCEPT;
  nvstx_status_t (*log_drain)(nvstx_handle_t ctx, nvstx_log_record_t *out, uint32_t cap, uint32_t *n_out,
                              nvstx_detail_t *d) NVSTX_NOEXCEPT;
  nvstx_status_t (*debug_snapshot)(nvstx_handle_t ctx, uint8_t *out, uint32_t cap, uint32_t *len,
                                   nvstx_detail_t *d) NVSTX_NOEXCEPT;
} nvstx_api_v1_t;
NVSTX_STATIC_ASSERT(sizeof(nvstx_api_v1_t) == 8 + 27 * sizeof(void *), "27 members in SEAM-10 §3.6 order");

/* The only exported symbol (nvstx_shim.map). abi_major must be 1; min_abi_minor must not exceed
 * NVSTX_SHIM_ABI_MINOR; out_size >= 8 (struct_size + reserved). The shim writes min(out_size, sizeof) bytes and sets
 * out->struct_size to the bytes written (§3.3). */
NVSTX_EXPORT nvstx_status_t nvstx_shim_query_api(uint16_t abi_major, uint16_t min_abi_minor, nvstx_api_v1_t *out,
                                                 uint32_t out_size) NVSTX_NOEXCEPT;

#ifdef __cplusplus
} /* extern "C" */
#endif
#endif /* NVSTX_NVIDIA_SHIM_H */
