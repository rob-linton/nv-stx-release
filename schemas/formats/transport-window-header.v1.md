<!--
x-nv-stx-seam: SEAM-09
x-nv-stx-seam-version: 0.12
-->
# Window header v1

Normative byte layout of the SEAM-09 §3.13 window header, which frames every payload window on the local IPC payload
channel and on the compatibility relay (§3.15). Golden fixtures: `fixtures/transport-window-header.v1/cases.tsv`,
written by the independent reference `tools/fixture-ref/transport_window_header.py` from this table, never from the
Rust codec (`crates/nv-stx-transport/src/window.rs`, CT-TR-05).

48 bytes, little-endian, followed by `payload_len` payload bytes (absent when `LOAN`).

| Offset | Size | Field | Rule |
|---|---|---|---|
| 0 | 4 | `magic` | ASCII `NVTW` (0x4E 0x56 0x54 0x57) |
| 4 | 2 | `header_version` | `1` |
| 6 | 2 | `flags` | bits 0-7 required: b0 `END_OF_STREAM`, b1 `ABORT`, b2 `LOAN` (phase 2 memfd loan), b3 `HAS_CRC`; bits 8-15 optional and ignored when unknown |
| 8 | 8 | `stream_id` | valid only on the bound session |
| 16 | 8 | `execution_gen` | equals the stream's descriptor |
| 24 | 4 | `window_seq` | monotonic per stream |
| 28 | 2 | `class` | SEAM-02 payload-class code 0x0401-0x0404 |
| 30 | 2 | `header_len` | `48` |
| 32 | 8 | `logical_offset` | bytes |
| 40 | 4 | `payload_len` | at most the negotiated window size, itself at most 16 MiB |
| 44 | 4 | `crc32c` | CRC-32C (Castagnoli) of the payload when `HAS_CRC`; `0` otherwise |

A receiver rejects a header for the first failing check, in this order:

1. fewer than 48 bytes (`Short`);
2. `magic` is not `NVTW` (`BadMagic`);
3. `header_version` is not 1 (`UnknownVersion`; the negative fixture with an unknown version, SEAM-01 §3.18);
4. `header_len` is not 48 (`BadHeaderLen`);
5. a required flag bit (0-7) that this version does not define is set (`UnknownRequiredFlag`; INV-TR-29: rejected,
   never stripped);
6. `class` is outside 0x0401-0x0404, including 0x0000 (`BadClass`);
7. `payload_len` exceeds the negotiated window size (`Oversize`);
8. `crc32c` is non-zero while `HAS_CRC` is clear (`CrcWithoutFlag`).

The header never names a tenant or namespace: a payload channel serves exactly one namespace (INV-TR-28). Checks
that need the stream's state (`stream_id`, `execution_gen`, `window_seq`, `logical_offset`, the CRC value) belong to
the channel reader, not to the header codec.
