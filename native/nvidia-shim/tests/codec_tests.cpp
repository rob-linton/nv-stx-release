// Part B3a codec tests (plan E8): the null backend's reference codecs against independent oracles.
//   DEFLATE: Python zlib streams; LZ4: spec-literal sequences; EC: golden parity from shift-and-add GF(2^8) plus every
//   erasure pattern of up to m blocks. Every negative is paired with the positive on the same vector. A run with zero
//   cases exits 2 (NO DATA). Results are SIMULATED (null backend reference, never vendor evidence).
#include <cstdio>
#include <cstring>
#include <vector>

#include "codec.hpp"
#include "codec_vectors.inc"

namespace {

int g_cases = 0, g_failures = 0;
#define CHECK(cond)                                              \
  do {                                                           \
    ++g_cases;                                                   \
    if (!(cond)) {                                               \
      ++g_failures;                                              \
      std::printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #cond); \
    }                                                            \
  } while (0)

using nvstx::codec::Result;
using Fn = Result (*)(const uint8_t *, uint64_t, uint8_t *, uint64_t, uint64_t *);

// Decodes `in` with capacity `cap`; returns the result and fills `out`.
Result run(Fn f, const uint8_t *in, size_t n, uint64_t cap, std::vector<uint8_t> *out) {
  out->assign(static_cast<size_t>(cap) + 1, 0xA5);  // one guard byte past the capacity
  uint64_t produced = 0;
  const Result r = f(in, n, out->data(), cap, &produced);
  const bool guard_intact = (*out)[static_cast<size_t>(cap)] == 0xA5;
  if (!guard_intact) std::printf("FAIL guard byte overwritten (cap %llu)\n", static_cast<unsigned long long>(cap));
  CHECK(guard_intact);
  out->resize(r == Result::Ok ? static_cast<size_t>(produced) : 0);
  return r;
}

void test_vectors(const char *what, Fn f, const CodecVector *v, size_t count) {
  for (size_t i = 0; i < count; ++i) {
    std::vector<uint8_t> out;
    // Positive: exact capacity decodes to the oracle's bytes.
    const bool ok = run(f, v[i].in, v[i].in_len, v[i].out_len, &out) == Result::Ok && out.size() == v[i].out_len &&
                    (v[i].out_len == 0 || std::memcmp(out.data(), v[i].out, v[i].out_len) == 0);
    if (!ok) std::printf("FAIL %s vector %s\n", what, v[i].name);
    CHECK(ok);
    // Negative: one byte less capacity is an overflow, never a silent truncation (paired with the positive above).
    if (v[i].out_len > 0) CHECK(run(f, v[i].in, v[i].in_len, v[i].out_len - 1, &out) == Result::OutputOverflow);
    // Negative: every truncation of the input fails (never Ok with the full output).
    bool trunc_ok = true;
    for (size_t cut = 0; cut < v[i].in_len; cut += (v[i].in_len > 64 ? v[i].in_len / 32 : 1)) {
      const Result r = run(f, v[i].in, cut, v[i].out_len, &out);
      if (r == Result::Ok && out.size() == v[i].out_len && v[i].out_len > 0) trunc_ok = false;
    }
    if (!trunc_ok) std::printf("FAIL %s vector %s: a truncated input decoded fully\n", what, v[i].name);
    CHECK(trunc_ok);
  }
}

void test_deflate() {
  test_vectors("deflate", nvstx::codec::inflate_raw, kDeflateVectors, sizeof kDeflateVectors / sizeof kDeflateVectors[0]);
  std::vector<uint8_t> out;
  // Reserved block type 3 (header bits: BFINAL=1, BTYPE=11).
  const uint8_t type3[] = {0x07, 0x00};
  CHECK(run(nvstx::codec::inflate_raw, type3, sizeof type3, 16, &out) == Result::Malformed);
  // Stored block with LEN/NLEN mismatch (paired: the same block with the correct NLEN decodes).
  const uint8_t stored_bad[] = {0x01, 0x03, 0x00, 0xFC, 0xFE, 'a', 'b', 'c'};
  const uint8_t stored_ok[] = {0x01, 0x03, 0x00, 0xFC, 0xFF, 'a', 'b', 'c'};
  CHECK(run(nvstx::codec::inflate_raw, stored_bad, sizeof stored_bad, 16, &out) == Result::Malformed);
  CHECK(run(nvstx::codec::inflate_raw, stored_ok, sizeof stored_ok, 16, &out) == Result::Ok && out.size() == 3 &&
        std::memcmp(out.data(), "abc", 3) == 0);
  // A distance reaching before the output start: fixed block, literal 'a' then length 3 distance 2.
  // Bits (LSB first): BFINAL=1, BTYPE=01, 'a' (0x61 -> 8-bit code 0x91), length code 257 (7-bit 0000001),
  // distance code 1 (5-bit 00001) = distance 2 > 1 byte produced.
  {
    uint32_t acc = 0;
    int nb = 0;
    std::vector<uint8_t> s;
    auto put = [&](uint32_t v, int n) {  // LSB-first raw bits
      for (int i = 0; i < n; ++i) {
        acc |= ((v >> i) & 1u) << nb;
        if (++nb == 8) {
          s.push_back(static_cast<uint8_t>(acc));
          acc = 0;
          nb = 0;
        }
      }
    };
    auto put_code = [&](uint32_t code, int n) {  // Huffman codes go MSB first
      for (int i = n - 1; i >= 0; --i) put((code >> i) & 1u, 1);
    };
    put(1, 1);
    put(1, 2);
    put_code(0x30 + 'a', 8);  // literal 'a'
    put_code(1, 7);           // 257: length 3
    put_code(1, 5);           // distance code 1: distance 2
    put_code(0, 7);           // 256: end of block
    if (nb) s.push_back(static_cast<uint8_t>(acc));
    CHECK(run(nvstx::codec::inflate_raw, s.data(), s.size(), 16, &out) == Result::Malformed);
    // Paired positive: distance code 0 (distance 1) repeats 'a' three times.
    s.clear();
    acc = 0;
    nb = 0;
    put(1, 1);
    put(1, 2);
    put_code(0x30 + 'a', 8);
    put_code(1, 7);
    put_code(0, 5);
    put_code(0, 7);
    if (nb) s.push_back(static_cast<uint8_t>(acc));
    CHECK(run(nvstx::codec::inflate_raw, s.data(), s.size(), 16, &out) == Result::Ok && out.size() == 4 &&
          std::memcmp(out.data(), "aaaa", 4) == 0);
  }
  // zlib-wrapped input (0x78 0x9C header) is not raw DEFLATE and is refused.
  const uint8_t zlib_hdr[] = {0x78, 0x9C, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01};
  CHECK(run(nvstx::codec::inflate_raw, zlib_hdr, sizeof zlib_hdr, 16, &out) != Result::Ok);
}

void test_lz4() {
  test_vectors("lz4", nvstx::codec::lz4_block_decompress, kLz4Vectors, sizeof kLz4Vectors / sizeof kLz4Vectors[0]);
  std::vector<uint8_t> out;
  // Offset 0 is invalid; paired with offset 1 (a run).
  const uint8_t off0[] = {0x10, 'x', 0x00, 0x00, 0x00};
  const uint8_t off1[] = {0x10, 'x', 0x01, 0x00, 0x00};
  CHECK(run(nvstx::codec::lz4_block_decompress, off0, sizeof off0, 64, &out) == Result::Malformed);
  CHECK(run(nvstx::codec::lz4_block_decompress, off1, sizeof off1, 64, &out) == Result::Ok && out.size() == 5 &&
        std::memcmp(out.data(), "xxxxx", 5) == 0);
  // An offset past the produced output (2 > 1 byte); paired with off1 above.
  const uint8_t off2[] = {0x10, 'x', 0x02, 0x00, 0x00};
  CHECK(run(nvstx::codec::lz4_block_decompress, off2, sizeof off2, 64, &out) == Result::Malformed);
  // Empty input is not a block.
  CHECK(run(nvstx::codec::lz4_block_decompress, off1, 0, 64, &out) == Result::Malformed);
  // A literal length extension running past the input.
  const uint8_t long_lit[] = {0xF0, 0xFF, 0xFF};
  CHECK(run(nvstx::codec::lz4_block_decompress, long_lit, sizeof long_lit, 1 << 20, &out) == Result::Malformed);
}

void test_ec() {
  // Field facts (shift-and-add values from the generator; the C++ uses tables).
  CHECK(nvstx::codec::gf_mul(2, 0x80) == kGfMul2x80);
  CHECK(nvstx::codec::gf_inv(2) == kGfInv2);
  bool inv_ok = true;
  for (unsigned a = 1; a < 256; ++a)
    inv_ok = inv_ok && nvstx::codec::gf_mul(static_cast<uint8_t>(a), nvstx::codec::gf_inv(static_cast<uint8_t>(a))) == 1;
  CHECK(inv_ok);
  for (const EcVector &v : kEcVectors) {
    const uint32_t k = v.k, m = v.m, n = k + m;
    std::vector<uint8_t> blocks(static_cast<size_t>(n) * kEcBlock);
    std::memcpy(blocks.data(), v.data, static_cast<size_t>(k) * kEcBlock);
    const uint8_t *data[32];
    uint8_t *parity[8];
    for (uint32_t j = 0; j < k; ++j) data[j] = blocks.data() + static_cast<size_t>(j) * kEcBlock;
    for (uint32_t i = 0; i < m; ++i) parity[i] = blocks.data() + static_cast<size_t>(k + i) * kEcBlock;
    CHECK(nvstx::codec::ec_encode(k, m, kEcBlock, data, parity) == Result::Ok);
    const bool golden = std::memcmp(parity[0], v.parity, static_cast<size_t>(m) * kEcBlock) == 0;
    if (!golden) std::printf("FAIL ec k=%u m=%u parity differs from the shift-and-add oracle\n", k, m);
    CHECK(golden);
    // Every erasure pattern of exactly m blocks (and so every smaller one): decode from the k survivors.
    uint32_t patterns = 0, bad = 0;
    for (uint64_t lost = 0; lost < (1ull << n); ++lost) {
      if (static_cast<uint32_t>(__builtin_popcountll(lost)) != m) continue;
      ++patterns;
      uint32_t present_idx[32], target_idx[8], np = 0, nt = 0;
      const uint8_t *present[32];
      std::vector<uint8_t> rebuilt(static_cast<size_t>(m) * kEcBlock);
      uint8_t *out[8];
      for (uint32_t b = 0; b < n; ++b) {
        if ((lost >> b) & 1u) {
          target_idx[nt] = b;
          out[nt] = rebuilt.data() + static_cast<size_t>(nt) * kEcBlock;
          ++nt;
        } else {
          present_idx[np] = b;
          present[np] = blocks.data() + static_cast<size_t>(b) * kEcBlock;
          ++np;
        }
      }
      if (nvstx::codec::ec_decode(k, m, kEcBlock, present_idx, present, nt, target_idx, out) != Result::Ok) {
        ++bad;
        continue;
      }
      for (uint32_t t = 0; t < nt; ++t)
        if (std::memcmp(out[t], blocks.data() + static_cast<size_t>(target_idx[t]) * kEcBlock, kEcBlock) != 0) ++bad;
    }
    if (bad) std::printf("FAIL ec k=%u m=%u: %u of %u erasure patterns did not rebuild\n", k, m, bad, patterns);
    CHECK(patterns > 0 && bad == 0);
    // Negatives: a present index listed twice, a target that is also present, more than m targets.
    uint32_t pidx[32], tidx[8] = {0};
    const uint8_t *pres[32];
    for (uint32_t r = 0; r < k; ++r) {
      pidx[r] = r;
      pres[r] = data[r];
    }
    std::vector<uint8_t> scratch(static_cast<size_t>(8) * kEcBlock);
    uint8_t *sout[8];
    for (uint32_t i = 0; i < 8; ++i) sout[i] = scratch.data() + static_cast<size_t>(i) * kEcBlock;
    tidx[0] = k;  // rebuild the first parity block from all data blocks: positive
    CHECK(nvstx::codec::ec_decode(k, m, kEcBlock, pidx, pres, 1, tidx, sout) == Result::Ok &&
          std::memcmp(sout[0], parity[0], kEcBlock) == 0);
    tidx[0] = 0;  // a present block as the target
    CHECK(nvstx::codec::ec_decode(k, m, kEcBlock, pidx, pres, 1, tidx, sout) == Result::Malformed);
    if (k >= 2) {
      pidx[1] = pidx[0];  // not ascending
      tidx[0] = k;
      CHECK(nvstx::codec::ec_decode(k, m, kEcBlock, pidx, pres, 1, tidx, sout) == Result::Malformed);
    }
    CHECK(nvstx::codec::ec_decode(k, m, kEcBlock, pidx, pres, m + 1, tidx, sout) == Result::Malformed);
  }
  // The Cauchy element for k=2, row 0, column 0 is inv(2 XOR 0) = inv(2), the generator's shift-and-add value.
  CHECK(nvstx::codec::ec_parity_coef(2, 0, 0) == kGfInv2);
}

}  // namespace

int main() {
  test_deflate();
  test_lz4();
  test_ec();
  std::printf("codec_tests cases=%d failures=%d\n", g_cases, g_failures);
  if (g_cases == 0) return 2;
  return g_failures == 0 ? 0 : 1;
}
