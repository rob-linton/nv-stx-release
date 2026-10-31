// LZ4 block decompressor (see codec.hpp), from lz4_Block_format.md. A block is a series of sequences:
//   token (literal length high nibble, match length low nibble), [literal length extension bytes],
//   literals, 2-byte little-endian offset, [match length extension bytes]; match length is the nibble value + 4.
// The last sequence carries literals only and ends the block. The end-of-block rules (last 5 bytes literals, last
// match at least 12 bytes before the end) bind compressors; this decoder accepts any well-formed stream (plan E3).
#include <cstring>

#include "codec.hpp"

namespace nvstx::codec {

Result lz4_block_decompress(const uint8_t *src, uint64_t n, uint8_t *dst, uint64_t cap, uint64_t *produced) noexcept {
  uint64_t ip = 0, op = 0;
  *produced = 0;
  if (n == 0) return Result::Malformed;  // the smallest block is one token
  for (;;) {
    if (ip >= n) return Result::Malformed;
    const uint8_t token = src[ip++];
    uint64_t lit = token >> 4;
    if (lit == 15) {
      uint8_t b;
      do {
        if (ip >= n) return Result::Malformed;
        b = src[ip++];
        lit += b;
        if (lit > n) return Result::Malformed;  // cannot exceed the input; also bounds the accumulation
      } while (b == 255);
    }
    if (lit > n - ip) return Result::Malformed;
    if (lit > cap - op) return Result::OutputOverflow;
    if (lit != 0) std::memcpy(dst + op, src + ip, static_cast<size_t>(lit));
    ip += lit;
    op += lit;
    if (ip == n) break;  // the last sequence: literals only
    if (n - ip < 2) return Result::Malformed;
    const uint64_t off = static_cast<uint64_t>(src[ip]) | (static_cast<uint64_t>(src[ip + 1]) << 8);
    ip += 2;
    if (off == 0 || off > op) return Result::Malformed;  // offset 0 is invalid; nothing before the output start
    uint64_t ml = token & 15u;
    if (ml == 15) {
      uint8_t b;
      do {
        if (ip >= n) return Result::Malformed;
        b = src[ip++];
        ml += b;
        if (ml > cap) return Result::OutputOverflow;  // bounds the accumulation
      } while (b == 255);
    }
    ml += 4;
    if (ml > cap - op) return Result::OutputOverflow;
    // Overlapping copy (offset < length repeats the pattern): byte by byte, front to back.
    const uint8_t *from = dst + (op - off);
    for (uint64_t i = 0; i < ml; ++i) dst[op + i] = from[i];
    op += ml;
  }
  *produced = op;
  return Result::Ok;
}

}  // namespace nvstx::codec
