<!-- x-nv-stx-seam: SEAM-18 -->
<!-- x-nv-stx-seam-version: 0.10 -->
# Live telemetry frames v1: NVTB, NVTC, NVTA, NVTF

Owner: SEAM-18 (§3.16, §3.20, §3.22). The seam names this file as the single definition of the live-telemetry
binary frames; where the seam lists fields without offsets (NVTC, NVTA), the offsets below are the v1 contract
[PROPOSED]. Implementations: `crates/nv-stx-telemetry/src/live/` (Rust) and the independent reference
`tools/fixture-ref/telemetry/nvt_ref.py` (golden fixtures under `schemas/telemetry/fixtures/`).

## Common rules

- All integers are big-endian. `[u8; 16]` IDs are the SEAM-02 `TypedId` bytes (`ProducerId` `tp`, `PublisherId`
  `pb`, `ShardId` `hd`, tenant and namespace IDs).
- Every frame starts with a 4-byte ASCII magic and a 1-byte `version` (`1`). A decoder that sees an unknown version
  discards the frame and counts it (SEAM-18 §3.22); it never guesses a layout.
- `header_len` must equal the value given for that frame and version.
- Reserved fields must be zero; a non-zero reserved field rejects the frame (room for a later version only).
- Counts are checked against the remaining length before anything is allocated; trailing bytes reject the frame.
- Enumerated codes outside their table reject the frame. `clock_state = 0` is invalid.
- `i64::MIN` (`0x8000000000000000`) in a wall-clock field means "unknown"; `0xFFFFFFFF` in `clock_uncert_us` means
  unqualified.

## CounterKey (8 bytes; SEAM-18 §3.16)

| Off | Size | Field | Values |
|---|---|---|---|
| 0 | 2 | `src_ix` | topology dictionary index; `0xFFFF` External, `0xFFFE` UnknownTopology, `0xFFFD` NodeLocal |
| 2 | 2 | `dst_ix` | as `src_ix` |
| 4 | 1 | `class` | `TrafficClass` 1-8 |
| 5 | 1 | `purpose` | `TransferPurpose` 0-5 |
| 6 | 1 | `transport` | SEAM-09 `TransportKind` code (opaque here) |
| 7 | 1 | `basis_level` | high nibble `ByteBasis` 1-3; low nibble level 0 (rack edge), 1 (node edge), 2 (named measure) |

## Entry (32 bytes)

| Off | Size | Field | Values |
|---|---|---|---|
| 0 | 8 | `key` | CounterKey |
| 8 | 1 | `kind` | 0 counter start/end pair, 1 counter end + delta, 2 gauge, 3 sub-transfer progress, 4 histogram bucket |
| 9 | 1 | `unit` | 0 bytes, 1 count, 2 ns, 3 ppm |
| 10 | 2 | `aux` | histogram bucket index or gauge scale |
| 12 | 4 | reserved | 0 |
| 16 | 8 | `v1` | end value / gauge value / cumulative bucket count |
| 24 | 8 | `v2` | start value / delta / 0 |

## ProducerBlock (64-byte header, then `entry_count` entries)

| Off | Size | Field | Notes |
|---|---|---|---|
| 0 | 16 | `producer_id` | |
| 16 | 4 | `boot_seq` | |
| 20 | 4 | `boot_nonce` | |
| 24 | 8 | `sample_seq` | fast: per tick; checkpoint: `checkpoint_seq` |
| 32 | 8 | `interval_start_wall_ns` | i64 |
| 40 | 8 | `interval_end_wall_ns` | i64 |
| 48 | 4 | `interval_len_us` | producer monotonic length |
| 52 | 4 | `clock_uncert_us` | |
| 56 | 1 | `coverage` | 0 complete, 1 partial, 2 empty, 3 sparse-complete |
| 57 | 1 | `clock_state` | 1 Unqualified, 2 Qualifying, 3 Qualified, 4 Degraded, 5 Blocked |
| 58 | 2 | `entry_count` | |
| 60 | 1 | `flags` | bit0 ambiguous attribution, bit1 mirror duplicate, bit2 reset seen, bit3 slower-than-30 Hz fields, bit4 missed ticks; bits 5-7 must be 0 |
| 61 | 1 | `missed_ticks` | saturating |
| 62 | 2 | reserved | 0 |

## Section (NVTB, NVTC; 40-byte header, then `block_count` producer blocks)

| Off | Size | Field |
|---|---|---|
| 0 | 16 | `tenant_id` (all zero with an all-zero namespace = system scope) |
| 16 | 16 | `namespace_id` |
| 32 | 2 | `block_count` |
| 34 | 6 | reserved (0) |

## NVTB fast batch, collector → publisher (header 88 bytes, then `section_count` sections)

| Off | Size | Field |
|---|---|---|
| 0 | 4 | magic `NVTB` |
| 4 | 1 | version `1` |
| 5 | 1 | flags: bit0 mirror copy, bit1 last subset of tick; bits 2-7 must be 0 |
| 6 | 2 | `header_len` = 88 |
| 8 | 16 | collector producer ID |
| 24 | 4 | collector `boot_seq` |
| 28 | 4 | collector `boot_nonce` |
| 32 | 8 | `batch_seq` |
| 40 | 16 | `shard_id` |
| 56 | 8 | installed assignment generation |
| 64 | 8 | infrastructure topology revision |
| 72 | 8 | `tick_wall_ns` (i64) |
| 80 | 2 | `subset_index` |
| 82 | 2 | `subset_count` |
| 84 | 2 | `section_count` |
| 86 | 2 | reserved (0) |

## NVTC reliable checkpoint, collector → baseline (header 88 bytes, then `section_count` sections) [PROPOSED offsets]

"Header as NVTB but magic NVTC, `checkpoint_seq` instead of `batch_seq`, no shard fields, plus the interval fields"
(SEAM-18 §3.20); the shard fields' 24 bytes carry the interval fields so the header length stays 88.

| Off | Size | Field |
|---|---|---|
| 0 | 4 | magic `NVTC` |
| 4 | 1 | version `1` |
| 5 | 1 | flags: bit1 last subset; bits 0 and 2-7 must be 0 (checkpoints are never mirrors) |
| 6 | 2 | `header_len` = 88 |
| 8 | 16 | collector producer ID |
| 24 | 4 | collector `boot_seq` |
| 28 | 4 | collector `boot_nonce` |
| 32 | 8 | `checkpoint_seq` |
| 40 | 8 | infrastructure topology revision |
| 48 | 8 | `interval_start_wall_ns` (i64) |
| 56 | 8 | `interval_end_wall_ns` (i64) |
| 64 | 4 | `interval_len_us` |
| 68 | 4 | `clock_uncert_us` |
| 72 | 8 | `tick_wall_ns` (i64) |
| 80 | 2 | `subset_index` |
| 82 | 2 | `subset_count` |
| 84 | 2 | `section_count` |
| 86 | 2 | reserved (0) |

Sections carry complete cumulative counters: a producer block in an NVTC never has `coverage = 3` (sparse-complete).

## NVTA checkpoint acknowledgement, baseline → collector (40 bytes) [PROPOSED offsets]

| Off | Size | Field |
|---|---|---|
| 0 | 4 | magic `NVTA` |
| 4 | 1 | version `1` |
| 5 | 1 | flags (0) |
| 6 | 2 | `header_len` = 40 |
| 8 | 16 | collector producer ID |
| 24 | 4 | `boot_seq` |
| 28 | 4 | `boot_nonce` |
| 32 | 8 | `acked_checkpoint_seq` |

## NVTF datagram, publisher → console (header 120 bytes, then `producer_block_count` producer blocks)

| Off | Size | Field |
|---|---|---|
| 0 | 4 | magic `NVTF` |
| 4 | 1 | version `1` |
| 5 | 1 | flags: bit0 last subset, bit1 node drill-down, bit2 publisher degraded, bit3 contains warm-mirror data; bits 4-7 must be 0 |
| 6 | 2 | `header_len` = 120 |
| 8 | 8 | `view_id` |
| 16 | 16 | `publisher_id` |
| 32 | 4 | `publisher_boot_seq` |
| 36 | 4 | `publisher_boot_nonce` |
| 40 | 8 | `frame_seq` |
| 48 | 16 | `shard_id` |
| 64 | 8 | `assignment_generation` |
| 72 | 8 | `topology_revision` |
| 80 | 8 | `dictionary_revision` |
| 88 | 4 | `reporting_rack_ix` |
| 92 | 2 | `subset_index` |
| 94 | 2 | `subset_count` (0 unknown) |
| 96 | 8 | `publish_wall_ns` (i64) |
| 104 | 4 | `publish_clock_uncert_us` |
| 108 | 2 | `producer_block_count` |
| 110 | 2 | `pub_rate_chz` |
| 112 | 8 | reserved (0) |

Default maximum datagram payload: 1,100 bytes (SEAM-18 §3.22); an encoder refuses a larger frame unless the caller
passes a larger negotiated limit.

## Version rule (SEAM-18 §5)

A layout change is a new `version` byte, deployed to publishers before collectors and consoles rely on it; v1 bytes
are never reinterpreted. Negative golden fixtures carry an unknown version (2) and must be rejected.
