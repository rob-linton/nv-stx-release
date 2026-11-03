<!--
x-nv-stx-seam: SEAM-06
x-nv-stx-seam-version: 0.5
-->
# `version-protection.v1`: per-version Object Lock state (SEAM-06 §3.14.1)

The bytes SEAM-03 ObjectVersion `protection` (field 64) stores verbatim (SEAM-03 R5: required, 1..=1,024 bytes, never
decoded by MD). SEAM-06 owns the encoding. Codec: `nv_stx_locks::protection::VersionProtection`. Independent
reference and golden vectors: `tools/fixture-ref/lk_version_protection.py`,
`crates/nv-stx-locks/tests/vectors/version-protection-v1.txt` (CT-LK-48).

## Layout (DM-CBE/1, SEAM-02 §3.16; every integer big-endian)

| # | Field | Encoding |
|---|---|---|
| 0 | struct header | `u16` struct code `0x0601`, then `u16` schema version `1` |
| 1 | `retention` | `Option`: `0x00`, or `0x01` then `mode u8` (1 Governance, 2 Compliance), `retain_until i64` (`UnixMillis`), `source u8` (1 BucketDefault, then `config_generation u64`; or 2 Explicit, with nothing after it) |
| 2 | `legal_hold.status` | `u8`: 1 Off, 2 On |
| 3 | `legal_hold.last_change` | `Option`: `0x00`, or `0x01` then `changed_at i64` (`UnixMillis`) and `change_audit_ref` (16 bytes, the SEAM-18 `AuditRef`, opaque) |
| 4 | `protection_generation` | `u64`, at least 1 |
| 5 | `published_under` | `Option` of the `WriterFenceRef` fields with no struct header: `identity_digest` (32 bytes), `fencing_counter u64` (at least 1), `session` (`LockSessionId`, 16 bytes, not all zero), `namespace_epoch u64` (at least 1) |
| 6 | `bucket_lock_config_generation` | `Option<u64>`, the value at least 1 |

## Rules (INV-LK-52)

A decoder refuses every one of these with `MalformedEncoding`, or `UnsupportedSchema` for a wrong struct code or
version. Construction refuses the same values, and nothing is defaulted or skipped:
- an `Option` tag other than 0 or 1, and a code outside its listed set (0 included);
- a zero generation, or an all-zero session;
- legal hold `On` without `last_change`;
- `source = BucketDefault` whose `config_generation` differs from `bucket_lock_config_generation`, or is present while
  that field is absent;
- a truncated value or a trailing byte.

## Named values (SEAM-03 R5)

A version published without Object Lock, and a delete marker (OD-LK-12: no retention or hold), carry
`{None, {Off, None}, 1, published_under, None}`. With no writer fence that is the 17 bytes
`0601 0001 00 01 00 0000000000000001 00 00` (vectors `unprotected-no-fence` and `delete-marker`).
