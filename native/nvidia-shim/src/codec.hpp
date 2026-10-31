// Reference software codecs for the null backend (SEAM-10 §3.19; part B3a, plan E2-E4).
//
// Written from the published format definitions, not from any vendor library:
//   - Reed-Solomon over GF(2^8), polynomial 0x11D, Cauchy parity matrix P[i][j] = 1 / ((k + i) XOR j)
//     (nv-stx matrix id 1, "cauchy-gf256-0x11d", null profile only; DOCA's matrices: qualify in M0, CT-FFI-23);
//   - LZ4 block format (lz4_Block_format.md); the frame format is not implemented (OD-FFI-15);
//   - raw DEFLATE (RFC 1951); zlib/gzip wrappers are not accepted.
// Every function is noexcept and allocates nothing: input is untrusted (stored object data), every read is bounded
// by the input length and every write by the destination capacity (SEAM-10 INV-FFI-05).
#pragma once

#include <cstdint>

namespace nvstx::codec {

enum class Result : uint8_t {
  Ok,
  Malformed,       // input violates the format (or is truncated)
  OutputOverflow,  // decoded data would exceed the destination capacity
  Singular,        // EC: the present rows do not form an invertible matrix (impossible for a valid Cauchy set)
};

constexpr uint32_t kEcMatrixCauchyGf256 = 1;  // nv-stx EC matrix id, null profile (plan E12; S15)
constexpr uint32_t kEcMaxK = 32;
constexpr uint32_t kEcMaxM = 8;

uint8_t gf_mul(uint8_t a, uint8_t b) noexcept;
uint8_t gf_inv(uint8_t a) noexcept;  // a != 0
// Parity matrix element P[i][j] for the given k (i < m, j < k).
uint8_t ec_parity_coef(uint32_t k, uint32_t i, uint32_t j) noexcept;

// Encode: data[0..k) and parity[0..m) are `block` bytes each and must not overlap one another.
Result ec_encode(uint32_t k, uint32_t m, uint64_t block, const uint8_t *const *data, uint8_t *const *parity) noexcept;

// Decode: `present_idx` lists the k available block indexes (ascending, each < k+m) with their buffers;
// `target_idx` lists the n_target indexes to rebuild (each < k+m, none present) with output buffers.
Result ec_decode(uint32_t k, uint32_t m, uint64_t block, const uint32_t *present_idx, const uint8_t *const *present,
                 uint32_t n_target, const uint32_t *target_idx, uint8_t *const *out) noexcept;

// LZ4 block: decodes all of src[0..n) into dst[0..cap); *produced = bytes written.
Result lz4_block_decompress(const uint8_t *src, uint64_t n, uint8_t *dst, uint64_t cap, uint64_t *produced) noexcept;

// Raw DEFLATE: decodes until the final block ends; *produced = bytes written. Bytes after the final block are ignored.
Result inflate_raw(const uint8_t *src, uint64_t n, uint8_t *dst, uint64_t cap, uint64_t *produced) noexcept;

}  // namespace nvstx::codec
