// Reference systematic Reed-Solomon (see codec.hpp). Blocks 0..k-1 are data, k..k+m-1 parity:
//   parity_i = sum_j P[i][j] * data_j  with  P[i][j] = 1 / ((k + i) XOR j)   (XOR is subtraction in GF(2^8)).
// Every square submatrix of a Cauchy matrix is invertible, so [I; P] is MDS: any k of the k+m blocks recover the rest.
#include <cstring>

#include "codec.hpp"

namespace nvstx::codec {
namespace {

struct Tables {
  uint8_t exp[512];
  uint8_t log[256];
  Tables() noexcept {
    unsigned x = 1;
    for (unsigned i = 0; i < 255; ++i) {
      exp[i] = static_cast<uint8_t>(x);
      log[x] = static_cast<uint8_t>(i);
      x <<= 1;
      if (x & 0x100u) x ^= 0x11Du;  // the field polynomial x^8 + x^4 + x^3 + x^2 + 1
    }
    for (unsigned i = 255; i < 512; ++i) exp[i] = exp[i - 255];
    log[0] = 0;  // unused: gf_mul short-circuits zero
  }
};

const Tables &tables() noexcept {
  static const Tables t;
  return t;
}

// dst ^= c * src over `n` bytes.
void mul_add(uint8_t *dst, const uint8_t *src, uint8_t c, uint64_t n) noexcept {
  if (c == 0) return;
  const Tables &t = tables();
  const unsigned lc = t.log[c];
  for (uint64_t i = 0; i < n; ++i) {
    const uint8_t s = src[i];
    if (s != 0) dst[i] ^= t.exp[t.log[s] + lc];
  }
}

}  // namespace

uint8_t gf_mul(uint8_t a, uint8_t b) noexcept {
  if (a == 0 || b == 0) return 0;
  const Tables &t = tables();
  return t.exp[t.log[a] + t.log[b]];
}

uint8_t gf_inv(uint8_t a) noexcept {
  const Tables &t = tables();
  return a == 0 ? 0 : t.exp[255 - t.log[a]];
}

uint8_t ec_parity_coef(uint32_t k, uint32_t i, uint32_t j) noexcept {
  return gf_inv(static_cast<uint8_t>((k + i) ^ j));  // (k+i) != j since j < k <= k+i; k+m <= 40 fits a byte
}

Result ec_encode(uint32_t k, uint32_t m, uint64_t block, const uint8_t *const *data, uint8_t *const *parity) noexcept {
  if (k == 0 || m == 0 || k > kEcMaxK || m > kEcMaxM) return Result::Malformed;
  for (uint32_t i = 0; i < m; ++i) {
    std::memset(parity[i], 0, static_cast<size_t>(block));
    for (uint32_t j = 0; j < k; ++j) mul_add(parity[i], data[j], ec_parity_coef(k, i, j), block);
  }
  return Result::Ok;
}

Result ec_decode(uint32_t k, uint32_t m, uint64_t block, const uint32_t *present_idx, const uint8_t *const *present,
                 uint32_t n_target, const uint32_t *target_idx, uint8_t *const *out) noexcept {
  if (k == 0 || m == 0 || k > kEcMaxK || m > kEcMaxM || n_target == 0 || n_target > m) return Result::Malformed;
  // A: the k x k generator rows of the present blocks; invert by Gauss-Jordan on [A | I].
  uint8_t a[kEcMaxK][2 * kEcMaxK];
  for (uint32_t r = 0; r < k; ++r) {
    const uint32_t idx = present_idx[r];
    if (idx >= k + m || (r > 0 && present_idx[r - 1] >= idx)) return Result::Malformed;
    for (uint32_t c = 0; c < k; ++c) a[r][c] = idx < k ? static_cast<uint8_t>(idx == c) : ec_parity_coef(k, idx - k, c);
    for (uint32_t c = 0; c < k; ++c) a[r][k + c] = static_cast<uint8_t>(r == c);
  }
  for (uint32_t col = 0; col < k; ++col) {
    uint32_t piv = col;
    while (piv < k && a[piv][col] == 0) ++piv;
    if (piv == k) return Result::Singular;
    if (piv != col)
      for (uint32_t c = 0; c < 2 * k; ++c) {
        const uint8_t tmp = a[col][c];
        a[col][c] = a[piv][c];
        a[piv][c] = tmp;
      }
    const uint8_t inv = gf_inv(a[col][col]);
    for (uint32_t c = 0; c < 2 * k; ++c) a[col][c] = gf_mul(a[col][c], inv);
    for (uint32_t r = 0; r < k; ++r) {
      if (r == col || a[r][col] == 0) continue;
      const uint8_t f = a[r][col];
      for (uint32_t c = 0; c < 2 * k; ++c) a[r][c] ^= gf_mul(f, a[col][c]);
    }
  }
  // data_j = sum_i Ainv[j][i] * present_i; a target parity row r: coef_i = sum_j P[r][j] * Ainv[j][i].
  for (uint32_t t = 0; t < n_target; ++t) {
    const uint32_t idx = target_idx[t];
    if (idx >= k + m) return Result::Malformed;
    for (uint32_t r = 0; r < k; ++r)
      if (present_idx[r] == idx) return Result::Malformed;
    uint8_t coef[kEcMaxK];
    for (uint32_t i = 0; i < k; ++i) {
      if (idx < k) {
        coef[i] = a[idx][k + i];
      } else {
        uint8_t s = 0;
        for (uint32_t j = 0; j < k; ++j) s ^= gf_mul(ec_parity_coef(k, idx - k, j), a[j][k + i]);
        coef[i] = s;
      }
    }
    std::memset(out[t], 0, static_cast<size_t>(block));
    for (uint32_t i = 0; i < k; ++i) mul_add(out[t], present[i], coef[i], block);
  }
  return Result::Ok;
}

}  // namespace nvstx::codec
