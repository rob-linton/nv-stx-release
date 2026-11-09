<!--
x-nv-stx-seam: SEAM-06
x-nv-stx-seam-version: 1.0
-->
# lock-token.v1: the writer-lock token (`x-nv-stx-lock-token`)

Contract: SEAM-06 §3.8 (payload, field values, verification order) on the SEAM-02 §3.14 scoped-token envelope.
Code: `crates/nv-stx-locks/src/token.rs`. Conformance: CT-LK-02 (`crates/nv-stx-locks/tests/ct_lk_02_lock_token.rs`).

## Layout (big-endian), 210 bytes

| Offset | Size | Field | Lock-token value |
|---|---|---|---|
| 0 | 1 | `envelope_version` | 1 |
| 1 | 1 | `token_kind` | 3 |
| 2 | 2 | `flags` | `0x0001` (has-bucket), other bits 0 |
| 4 | 1 | `authority_scope` | 2 (cluster) |
| 5 | 16 | `authority_id` | `ClusterId` |
| 21 | 16 | `tenant_id` | tenant of the lock identity |
| 37 | 16 | `namespace_id` | namespace of the lock identity = the endpoint namespace |
| 53 | 16 | `bucket_id` | immutable bucket ID |
| 69 | 8 | `scope_generation` | `NamespaceEpoch` at issue (non-zero) |
| 77 | 8 | `expires_at_ms` | non-zero; `2^64 − 1` when issued without qualified time |
| 85 | 4 | `sealing_key_id` | namespace `lock-token` ring key ID (`LockTokenKeyGeneration`, non-zero) |
| 89 | 4 | `payload_len` | 89 |
| 93 | 89 | payload (AES-256-GCM ciphertext) | below |
| 182 | 12 | nonce | |
| 194 | 16 | tag | |

Bytes `0..93` are the AEAD associated data. Payload v1 (plaintext, 89 bytes):

| Offset | Size | Field | Rule |
|---|---|---|---|
| 0 | 1 | `flags` | bit 0 = workflow lock; other bits 0 |
| 1 | 32 | `identity_digest` | SEAM-06 §3.5: SHA-256(`"nv-stx/SEAM-06/lock-identity/v1"` ‖ 0x00 ‖ tenant ‖ namespace ‖ bucket ‖ u32_be(len(key)) ‖ key) |
| 33 | 8 | `namespace_epoch` | = header `scope_generation` |
| 41 | 8 | `fencing_counter` | non-zero |
| 49 | 16 | `lock_session_id` | non-zero |
| 65 | 16 | `owner_principal_id` | non-zero |
| 81 | 8 | `issued_at_ms` | informational |

Text form: base64url without padding, exactly 280 characters, no prefix. `lock_token_fp` is SHA-256 over the 210 token
bytes (`lock_token_fp_sha256` below); logs carry only its first 8 bytes as hex (`lock_token_fp`).

The rules marked "non-zero" for `scope_generation`, `sealing_key_id` and the payload IDs come from SEAM-06 INV-LK-37
(a missing or zero epoch, generation or ID rejects) and SEAM-02 §3.2 (all-zero IDs are invalid); §3.8 itself names only
`expires_at_ms ≠ 0`.

## Vectors (`schemas/formats/fixtures/lock-token.v1/vectors.txt`)

Laid by `tools/fixture-ref/lock_token_ref.py`, an independent reference written from the SEAM-06 §3.5/§3.8 tables with
Python's `hashlib` and the `cryptography` package's AES-GCM, never from the Rust code. Regenerate with
`python3 -I tools/fixture-ref/lock_token_ref.py --print` and check with `--check`; never edit by hand.

Fixed test inputs:

| Input | Value |
|---|---|
| cluster | `c1` × 16 (other cluster `c2` × 16) |
| tenant | `11` × 16 (other tenant `12` × 16) |
| namespace | `22` × 16 (other namespace `23` × 16) |
| bucket | `42` × 16 |
| key | UTF-8 `reports/2026//Q3/café über.csv/` (repeated and trailing slash, non-ASCII, a space) |
| namespace epoch | 7 |
| fencing counter | 42 |
| lock session | `01..10` |
| owner principal | `a0..af` |
| `issued_at_ms` | 1,800,000,000,000 |
| `expires_at_ms` | `issued_at_ms` + 7 days = 1,800,604,800,000 |
| `sealing_key_id` | 3 |
| ring key | `00..1f` (32 bytes) |
| nonce | `b0..bb` (12 bytes) |

Each negative case breaks exactly one rule (`why`), sealed with the same ring key and nonce, and names the stage that
must refuse it: `plaintext` (§3.8 steps 2-3, `check_plaintext`, no key) or `open` (step 5, `open`, with the ring key).
Both stages refuse with the single `LK_TOKEN_INVALID` value; a foreign-namespace token is refused exactly like a
malformed one.
