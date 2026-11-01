/* nvstx_fabric_shim.h: nv-stx fabric shim C ABI, version 0.1 (SEAM-10 §3.24, document version 0.5).
 *
 * The vendor-neutral RDMA boundary of D35 item 4, separate from the NVIDIA shim (native/nvidia-shim) so that a
 * generic-host artifact never contains nv-stx-nvidia* (SEAM-10 §3.23). Normative text: SEAM-10 §3.24, which applies
 * the §3.20 convention set unchanged. This header is C11 using only <stdint.h> and <stddef.h>; it never includes a
 * vendor header (libfabric, NIXL). Fixed-width integers only, no bool and no C enum in structs, every crossing struct
 * leads with uint32_t struct_size, and every size and offset SEAM-10 §3.24 states is asserted below. Rust mirrors the
 * same numbers in crates/nv-stx-fabric-sys/src/bindings_v0.rs: the §3.24 layout table is the oracle for both.
 *
 * ABI 0.x is pre-freeze; ABI 1.0 freezes with the libfabric backend. This version has the null backend only.
 */
#ifndef NVSTX_FABRIC_SHIM_H
#define NVSTX_FABRIC_SHIM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
#define NVSTX_FABRIC_NOEXCEPT noexcept
#define NVSTX_FABRIC_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
extern "C" {
#else
#define NVSTX_FABRIC_NOEXCEPT
#define NVSTX_FABRIC_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif

#define NVSTX_FABRIC_EXPORT __attribute__((visibility("default")))

/* SEAM-10 §3.24: ABI version and the seam document version (diagnostic only, as §3.2 step 4). */
#define NVSTX_FABRIC_ABI_MAJOR 0u
#define NVSTX_FABRIC_ABI_MINOR 1u
#define NVSTX_FABRIC_SEAM_VERSION "0.5"

/* Statuses: 0 is the only success; any other value, including one this header does not list, is an error. */
typedef uint32_t nvstx_fabric_status_t;
#define NVSTX_FABRIC_OK 0u
#define NVSTX_FABRIC_E_INVALID_ARGUMENT 1u
#define NVSTX_FABRIC_E_ABI_MISMATCH 2u
#define NVSTX_FABRIC_E_NO_MEMORY 3u
#define NVSTX_FABRIC_E_INTERNAL_EXCEPTION 4u
#define NVSTX_FABRIC_E_NOT_IMPLEMENTED 5u

/* build_info.build_flags bits. Production admission refuses NULL_BACKEND (as INV-FFI-24). */
#define NVSTX_FABRIC_BUILD_NULL_BACKEND 0x1u

/* report.write_emulated / report.read_emulated values. */
#define NVSTX_FABRIC_EMULATION_REAL 0u
#define NVSTX_FABRIC_EMULATION_EMULATED 1u
#define NVSTX_FABRIC_EMULATION_UNKNOWN 2u

/* Build information. Strings are NUL-terminated and zero-padded. */
typedef struct nvstx_fabric_build_info {
  uint32_t struct_size;  /* in: the caller's sizeof; out: the bytes the shim wrote */
  uint32_t build_flags;  /* NVSTX_FABRIC_BUILD_* */
  char backend[16];      /* "null" in this version */
  char seam_version[8];  /* NVSTX_FABRIC_SEAM_VERSION */
} nvstx_fabric_build_info_t;
NVSTX_FABRIC_STATIC_ASSERT(sizeof(nvstx_fabric_build_info_t) == 32, "build_info is 32 bytes (SEAM-10 §3.24)");
NVSTX_FABRIC_STATIC_ASSERT(offsetof(nvstx_fabric_build_info_t, build_flags) == 4, "build_flags at 4");
NVSTX_FABRIC_STATIC_ASSERT(offsetof(nvstx_fabric_build_info_t, backend) == 8, "backend at 8");
NVSTX_FABRIC_STATIC_ASSERT(offsetof(nvstx_fabric_build_info_t, seam_version) == 24, "seam_version at 24");

/* Probe report: what the backend observed. The null backend reports provider "", 0 devices, emulation unknown. */
typedef struct nvstx_fabric_report {
  uint32_t struct_size;     /* in: the caller's sizeof; out: the bytes the shim wrote */
  uint32_t device_count;    /* devices of `provider` the backend can open */
  char provider[32];        /* the libfabric provider name, for example "efa"; "" when none */
  uint8_t write_emulated;   /* NVSTX_FABRIC_EMULATION_* for RDMA write */
  uint8_t read_emulated;    /* NVSTX_FABRIC_EMULATION_* for RDMA read */
  uint8_t reserved[6];      /* zero */
} nvstx_fabric_report_t;
NVSTX_FABRIC_STATIC_ASSERT(sizeof(nvstx_fabric_report_t) == 48, "report is 48 bytes (SEAM-10 §3.24)");
NVSTX_FABRIC_STATIC_ASSERT(offsetof(nvstx_fabric_report_t, device_count) == 4, "device_count at 4");
NVSTX_FABRIC_STATIC_ASSERT(offsetof(nvstx_fabric_report_t, provider) == 8, "provider at 8");
NVSTX_FABRIC_STATIC_ASSERT(offsetof(nvstx_fabric_report_t, write_emulated) == 40, "write_emulated at 40");
NVSTX_FABRIC_STATIC_ASSERT(offsetof(nvstx_fabric_report_t, read_emulated) == 41, "read_emulated at 41");
NVSTX_FABRIC_STATIC_ASSERT(offsetof(nvstx_fabric_report_t, reserved) == 42, "reserved at 42");

/* The v0 function table. A caller's `out` must carry a struct_size of at least the shim's sizeof, else
 * NVSTX_FABRIC_E_INVALID_ARGUMENT. Members are only ever appended; ABI v0 has no callback (INV-FFI-02, -03). */
typedef struct nvstx_fabric_api_v0 {
  uint32_t struct_size;
  uint32_t abi_major;
  uint32_t abi_minor;
  uint32_t reserved0;
  nvstx_fabric_status_t (*build_info)(nvstx_fabric_build_info_t *out);
  nvstx_fabric_status_t (*probe)(nvstx_fabric_report_t *out);
} nvstx_fabric_api_v0_t;
NVSTX_FABRIC_STATIC_ASSERT(offsetof(nvstx_fabric_api_v0_t, build_info) == 16, "build_info member at 16");
#if UINTPTR_MAX == 0xFFFFFFFFFFFFFFFFu
NVSTX_FABRIC_STATIC_ASSERT(sizeof(nvstx_fabric_api_v0_t) == 32, "api_v0 is 32 bytes on LP64 (SEAM-10 §3.24)");
NVSTX_FABRIC_STATIC_ASSERT(offsetof(nvstx_fabric_api_v0_t, probe) == 24, "probe member at 24 on LP64");
#endif

/* The one exported symbol. Returns NVSTX_FABRIC_E_ABI_MISMATCH for a major other than NVSTX_FABRIC_ABI_MAJOR or a
 * minor above NVSTX_FABRIC_ABI_MINOR, and NVSTX_FABRIC_E_INVALID_ARGUMENT for a null `out`. On success *out points
 * at a static table that lives as long as the library, which is never unloaded. */
NVSTX_FABRIC_EXPORT nvstx_fabric_status_t nvstx_fabric_query_api(uint32_t abi_major, uint32_t abi_minor,
                                                                 const nvstx_fabric_api_v0_t **out)
    NVSTX_FABRIC_NOEXCEPT;

#ifdef __cplusplus
}
#endif

#endif /* NVSTX_FABRIC_SHIM_H */
