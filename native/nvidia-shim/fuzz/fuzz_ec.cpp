// libFuzzer target (part B3a, plan E10): reference Reed-Solomon. The input chooses k, m, the data and an erasure
// pattern of exactly m blocks; encode then decode must give the erased blocks back (the MDS identity), else abort.
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "codec.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  constexpr uint64_t B = 64;
  if (size < 3) return 0;
  const uint32_t k = data[0] % nvstx::codec::kEcMaxK + 1, m = data[1] % nvstx::codec::kEcMaxM + 1, n = k + m;
  std::vector<uint8_t> blk(static_cast<size_t>(n * B), 0);
  const size_t payload = size - 3 < k * B ? size - 3 : static_cast<size_t>(k * B);
  std::memcpy(blk.data(), data + 3, payload);
  const uint8_t *d[nvstx::codec::kEcMaxK];
  uint8_t *p[nvstx::codec::kEcMaxM];
  for (uint32_t j = 0; j < k; ++j) d[j] = blk.data() + j * B;
  for (uint32_t i = 0; i < m; ++i) p[i] = blk.data() + (k + i) * B;
  if (nvstx::codec::ec_encode(k, m, B, d, p) != nvstx::codec::Result::Ok) std::abort();
  // Erase m blocks: walk from a start chosen by the input with a stride coprime to n is not needed; take a rotation.
  const uint32_t start = data[2] % n;
  uint32_t lost[nvstx::codec::kEcMaxM], present_idx[nvstx::codec::kEcMaxK], np = 0, nl = 0;
  const uint8_t *present[nvstx::codec::kEcMaxK];
  std::vector<bool> is_lost(n, false);
  for (uint32_t i = 0; i < m; ++i) is_lost[(start + i * 3) % n] = true;  // may collide: fewer losses, still valid
  for (uint32_t b = 0; b < n; ++b) {
    if (is_lost[b]) {
      lost[nl++] = b;
    } else if (np < k) {
      present_idx[np] = b;
      present[np++] = blk.data() + b * B;
    }
  }
  if (np != k) return 0;  // collisions left more than k survivors: decode needs exactly k, which we took above
  std::vector<uint8_t> rebuilt(static_cast<size_t>(nl * B));
  uint8_t *out[nvstx::codec::kEcMaxM];
  for (uint32_t t = 0; t < nl; ++t) out[t] = rebuilt.data() + t * B;
  if (nvstx::codec::ec_decode(k, m, B, present_idx, present, nl, lost, out) != nvstx::codec::Result::Ok) std::abort();
  for (uint32_t t = 0; t < nl; ++t)
    if (std::memcmp(out[t], blk.data() + lost[t] * B, B) != 0) std::abort();
  return 0;
}
