/* ext-provider-abi.v1.h: the provider C ABI v1 for independently loaded trusted providers (CAbiModule).
 *
 * Normative text: PLANS/architecture/seams/SEAM-16-plugin-extension.md §3.19.4. The conventions come from
 * SEAM-10's shared header (native/include/nvstx_common.h): nvstx_hdr_t first, fixed-width fields, nvstx_status_t
 * with 0 the only success, unknown required_flags rejected, NVSTX_E_PANIC (-63) for a caught panic (OD-EXT-07 /
 * OD-FFI-11). Header-only (SEAM-01 INV-WS-02, 0.40): declarations and constants, no function bodies, no inline
 * functions, no macro with a brace. Every name carries the nvstx_provider_ prefix so this header and the NVIDIA
 * shim header can share one translation unit. The shared header is included by name (SEAM-16 0.22): the build puts
 * its directory on the include path (native/include here, the SDK's include directory elsewhere), so this file can
 * be copied out of this repository unchanged.
 * x-nv-stx-seam: SEAM-16
 * x-nv-stx-seam-version: 1.0
 */
#ifndef NVSTX_EXT_PROVIDER_ABI_V1_H
#define NVSTX_EXT_PROVIDER_ABI_V1_H

#include "nvstx_common.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NVSTX_PROVIDER_ABI_MAJOR 1u
#define NVSTX_PROVIDER_ABI_MINOR 0u

/* An opaque provider context, owned by the host and returned by init. */
typedef struct nvstx_provider_ctx {
  uint64_t hi;
  uint64_t lo;
} nvstx_provider_ctx_t;

/* A borrowed buffer: valid only between submit_batch and that operation's completion. Within one batch no output
 * overlaps an input or another output (SEAM-16 0.19 §3.19.4). */
typedef struct nvstx_provider_buf {
  uint64_t ptr;
  uint64_t len;
  uint32_t class_tag;
  uint32_t flags;
} nvstx_provider_buf_t;

/* The provider's table, filled by nvstx_provider_query_v1. reserved0 and reserved1 are zero in v1.0, and the host
 * refuses any other value. The release is identified by the file descriptor the host verified, never by the table: a
 * provider cannot know the digest of the release that contains it (that digest covers the manifest, which lists this
 * library's own file hash). */
typedef struct nvstx_provider_api_v1 {
  nvstx_hdr_t hdr;                 /*   0 */
  char        family[64];          /*  16 NUL-terminated, e.g. "nv-stx.transform.codec.v1" */
  uint16_t    family_major;        /*  80 */
  uint16_t    family_minor;        /*  82 */
  uint32_t    reserved0;           /*  84 zero */
  uint8_t     reserved1[32];       /*  88 zero */
  nvstx_status_t (*describe)(void *out, uint64_t out_size);                                   /* 120 */
  nvstx_status_t (*init)(const void *cfg, uint64_t cfg_len, nvstx_provider_ctx_t *ctx);      /* 128 */
  nvstx_status_t (*submit_batch)(nvstx_provider_ctx_t ctx, const nvstx_provider_buf_t *in, uint32_t n_in,
                                 const nvstx_provider_buf_t *out, uint32_t n_out, uint64_t op_id); /* 136 */
  /* completions holds max records of the family's completion record (family-defined, SEAM-16 0.19 §3.19.4; the host
   * admits only a family whose record it knows), and *n is never above max. */
  nvstx_status_t (*poll)(nvstx_provider_ctx_t ctx, void *completions, uint32_t max, uint32_t *n); /* 144 */
  nvstx_status_t (*cancel)(nvstx_provider_ctx_t ctx, uint64_t op_id);                          /* 152 */
  nvstx_status_t (*fini)(nvstx_provider_ctx_t ctx);  /* 160 only when no operation is in flight */
} nvstx_provider_api_v1_t;

/* The single exported symbol. A wrong major or a minor newer than the provider returns NVSTX_E_ABI_MISMATCH and
 * zeroes *out; out_size smaller than the v1 table returns NVSTX_E_INVALID_ARGUMENT. */
nvstx_status_t nvstx_provider_query_v1(uint32_t major, uint32_t minor, nvstx_provider_api_v1_t *out,
                                       uint64_t out_size);

/* The contract family nv-stx.ec.v1 (S4.12; the XO's ruling of 12 November 2026 under OD-EXT-03 interim (b)): erasure
 * coding (CP-012) over the host's lent buffers, version 1.0. Its completion record is the 16-byte record of uint64_t
 * op_id, nvstx_status_t status and uint32_t out_len, one per accepted batch. A batch's first input is one
 * nvstx_provider_ec_req_v1_t; every other buffer of the batch is one fragment of exactly fragment_len bytes.
 *   QUERY        inputs: the request alone (k, m, present, fragment_len, coding_scheme and coding_matrix_version
 *                zero); outputs: one buffer of at least 4 bytes, which receives the provider's coding_scheme and
 *                coding_matrix_version as two little-endian uint16_t (out_len 4).
 *   ENCODE       inputs: the request, then the k data fragments in order; outputs: the m parity fragments in order
 *                (out_len m * fragment_len).
 *   RECONSTRUCT  inputs: the request, then the fragments whose bit is set in present (bit i is fragment i: data
 *                0..k-1, parity k..k+m-1), ascending, at least k of them; outputs: the k data fragments, rebuilt
 *                (out_len k * fragment_len).
 * k and m are at least 1 and k + m at most 64. For ENCODE and RECONSTRUCT the request names the coding_scheme and
 * coding_matrix_version (SEAM-04 §3.12) the host expects, and a provider that computes another refuses the batch with
 * NVSTX_E_UNSUPPORTED. A malformed request (a size, version, unknown required flag, non-zero reserved byte, count or
 * length the op does not take) is refused with NVSTX_E_INVALID_ARGUMENT; a refused batch holds no buffer. */
#define NVSTX_PROVIDER_EC_FAMILY "nv-stx.ec.v1"
#define NVSTX_PROVIDER_EC_OP_QUERY 1u
#define NVSTX_PROVIDER_EC_OP_ENCODE 2u
#define NVSTX_PROVIDER_EC_OP_RECONSTRUCT 3u

typedef struct nvstx_provider_ec_req_v1 {
  nvstx_hdr_t hdr;                    /*  0 struct_size 48, struct_version 1, required_flags 0 */
  uint32_t    op;                     /* 16 NVSTX_PROVIDER_EC_OP_* */
  uint16_t    coding_scheme;          /* 20 */
  uint16_t    coding_matrix_version;  /* 22 */
  uint8_t     k;                      /* 24 */
  uint8_t     m;                      /* 25 */
  uint8_t     reserved0[6];           /* 26 zero */
  uint64_t    present;                /* 32 RECONSTRUCT only, else zero */
  uint64_t    fragment_len;           /* 40 zero for QUERY */
} nvstx_provider_ec_req_v1_t;

NVSTX_STATIC_ASSERT(sizeof(nvstx_provider_ctx_t) == 16, "nvstx_provider_ctx_t is 16 bytes");
NVSTX_STATIC_ASSERT(sizeof(nvstx_provider_buf_t) == 24, "nvstx_provider_buf_t is 24 bytes");
NVSTX_STATIC_ASSERT(offsetof(nvstx_provider_api_v1_t, family) == 16, "family at 16");
NVSTX_STATIC_ASSERT(offsetof(nvstx_provider_api_v1_t, reserved1) == 88, "reserved1 at 88");
NVSTX_STATIC_ASSERT(offsetof(nvstx_provider_api_v1_t, describe) == 120, "describe at 120");
NVSTX_STATIC_ASSERT(offsetof(nvstx_provider_api_v1_t, fini) == 160, "fini at 160");
NVSTX_STATIC_ASSERT(sizeof(nvstx_provider_api_v1_t) == 168, "nvstx_provider_api_v1_t is 168 bytes");
NVSTX_STATIC_ASSERT(offsetof(nvstx_provider_ec_req_v1_t, op) == 16, "op at 16");
NVSTX_STATIC_ASSERT(offsetof(nvstx_provider_ec_req_v1_t, present) == 32, "present at 32");
NVSTX_STATIC_ASSERT(sizeof(nvstx_provider_ec_req_v1_t) == 48, "nvstx_provider_ec_req_v1_t is 48 bytes");

#ifdef __cplusplus
}
#endif

#endif /* NVSTX_EXT_PROVIDER_ABI_V1_H */
