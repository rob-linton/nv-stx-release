/* nvstx_common.h: the FFI conventions shared by every nv-stx native boundary (SEAM-10 §3.3, §3.5, §3.20; 0.7).
 *
 * Normative text: PLANS/architecture/seams/SEAM-10-native-ffi.md. The NVIDIA shim (nvstx_nvidia_shim.h) and the
 * SEAM-16 provider C ABI (schemas/ffi/ext-provider-abi.v1.h, OD-EXT-07 / OD-FFI-11) both include it, so one status
 * set, one struct header and one error-detail record serve both. Header-only (SEAM-01 INV-WS-02, 0.40): declarations
 * and constants, no function bodies, no inline functions, C11 with <stdint.h> and <stddef.h> only.
 * x-nv-stx-seam: SEAM-10
 */
#ifndef NVSTX_COMMON_H
#define NVSTX_COMMON_H

#include <stddef.h>
#include <stdint.h>

#ifndef NVSTX_STATIC_ASSERT
#ifdef __cplusplus
#define NVSTX_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#else
#define NVSTX_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* ---- §3.5 status codes: 0 is the only success value ---- */
typedef int32_t nvstx_status_t;
#define NVSTX_OK                       0
#define NVSTX_E_INVALID_ARGUMENT      (-1)
#define NVSTX_E_OUT_OF_BOUNDS         (-2)
#define NVSTX_E_STALE_HANDLE          (-3)
#define NVSTX_E_WRONG_HANDLE_KIND     (-4)
#define NVSTX_E_ABI_MISMATCH          (-5)
#define NVSTX_E_OWNER_MISMATCH        (-6)
#define NVSTX_E_UNSUPPORTED           (-10)
#define NVSTX_E_NOT_QUALIFIED         (-11)
#define NVSTX_E_LIMIT_EXCEEDED        (-12)
#define NVSTX_E_QUEUE_FULL            (-20)
#define NVSTX_E_NO_MEMORY             (-21)
#define NVSTX_E_RESOURCE_EXHAUSTED    (-22)
#define NVSTX_E_BUSY                  (-23)
#define NVSTX_E_NOT_CANCELLABLE       (-24)
#define NVSTX_E_CANCELLED             (-30)
#define NVSTX_E_DEVICE_ERROR          (-40)
#define NVSTX_E_DATA_INTEGRITY        (-41)
#define NVSTX_E_REMOTE_ERROR          (-42)
#define NVSTX_E_TRANSPORT_UNAVAILABLE (-43)
#define NVSTX_E_FENCED                (-50)
#define NVSTX_E_FENCE_UNPROVEN        (-51)
#define NVSTX_E_INTERNAL_EXCEPTION    (-60)
#define NVSTX_E_INTERNAL              (-61)
#define NVSTX_E_VENDOR_UNKNOWN        (-62)
/* 0.7: a Rust panic caught at a provider export (catch_unwind, SEAM-16 §3.19.4); the provider is fail-stopped. The
 * NVIDIA shim itself never returns it. */
#define NVSTX_E_PANIC                 (-63)

/* §3.5 vendor component ids (nvstx_error_detail_t.vendor_component, nvstx_log_record_t.component). */
#define NVSTX_VC_SHIM  1u
#define NVSTX_VC_DOCA  2u
#define NVSTX_VC_NIXL  3u
#define NVSTX_VC_CUOBJ 4u
#define NVSTX_VC_LIBC  5u
#define NVSTX_VC_UCX   6u

/* ---- §3.3 common header: every crossing struct begins with it (exceptions listed in §3.3) ---- */
typedef struct nvstx_hdr {
  uint32_t struct_size;    /* 0 */
  uint32_t struct_version; /* 4 */
  uint64_t required_flags; /* 8  unknown bits => NVSTX_E_ABI_MISMATCH, never stripped */
} nvstx_hdr_t;
NVSTX_STATIC_ASSERT(sizeof(nvstx_hdr_t) == 16, "nvstx_hdr_t is 16 bytes (SEAM-10 §3.3)");

/* ---- §3.5 error detail (begins with struct_size, §3.3 exception) ---- */
typedef struct nvstx_error_detail {
  uint32_t struct_size;      /*  0 */
  uint32_t struct_version;   /*  4 */
  int64_t  vendor_code;      /*  8  raw vendor error value, 0 if none */
  uint32_t vendor_component; /* 16  NVSTX_VC_* */
  uint32_t message_id;       /* 20  stable id in schemas/errors/nvstx-shim-status.v1.json */
  char     message[96];      /* 24  NUL-terminated; no addresses, keys, tokens or payload */
} nvstx_error_detail_t;
NVSTX_STATIC_ASSERT(sizeof(nvstx_error_detail_t) == 120, "nvstx_error_detail_t is 120 bytes (SEAM-10 §3.5)");
NVSTX_STATIC_ASSERT(offsetof(nvstx_error_detail_t, message) == 24, "message at offset 24");

#ifdef __cplusplus
}
#endif

#endif /* NVSTX_COMMON_H */
