# `nvwk/1` message-body golden fixtures (SEAM-16 0.3 §3.12.2, §3.12.5)

These are hand-assembled from the field numbers in `schemas/rpc/ext-worker/v1/{worker,hook}.proto` and annotated
field by field. They are not produced by the codec under test (M0 rule F24). Each `.hex` file holds:
- `# message:`: the message type;
- `# expect:`: `ok` (decodes and re-encodes byte for byte) or `mismatch` (decodes, but re-encoding differs because
  the bytes carry a field the `.proto` does not define);
- optionally `# critical: true` (the body carries an `extensions` entry with `critical = true`; a receiver must
  reject the frame, INV-EXT-75);
- optionally `# cap: over` (a worker message with more `extensions` entries than SEAM-16 0.13 §3.12.2 allows, 16;
  valid protobuf, but the broker refuses it before decoding the 17th entry, INV-EXT-76). `hello-16-extensions.hex` is
  the same message at the cap;
- hex bytes, with `#` comments.

`host-call-log.hex`, `host-result-ok.hex` (an empty body: every field at its default) and `host-result-denied.hex`
are the `HOST_CALL`/`HOST_RESULT` pair of WP-D2-02 slice 3, with a `log` (0x000B) `LogRecord` as the call's `args`.

`hello-ack-config.hex` is `hello-ack.hex` with field 6, the binding's settings (WP-D2-02 slice 4): JCS bytes
`{"required":"dataset-id"}` and their SHA-256, computed with `sha256sum` (the comment in the file). It is also the exact
`HELLO_ACK` the broker sends for those settings (`ct_ext_21_session`). `hello-ack.hex` keeps its meaning as a body
without config, which a worker now refuses as a protocol violation.

`invoke-result-deny-code.hex` is `invoke-result-deny.hex` with `Decision` field 3, a plugin-declared error code
(`missing-dataset-id`, WP-D2-02 slice 6); the worker's mirror encodes the same values to the same bytes.

`host-call-state-get.hex` (0x0006 `state_get`, args a `StateGetArgs` with the key `counter`), `host-call-state-cas.hex`
(0x0007 `state_compare_exchange`, args a `StateCasArgs`: key `counter`, expected version 1, value `2`) and
`host-result-state-cas.hex` (the OK answer to that call, value a `StateCasValue`: swapped, version 2) are the binding
state calls of WP-D2-02 slice 5. The worker's runtime sends exactly the two `HOST_CALL` bodies for those calls
(`nv-stx-plugin-sdk-rt` host tests). The broker's reader reads the same key, version and value from their `args` as
prost does, and the broker answers that exchange with exactly the `HOST_RESULT` bytes (`ct_ext_21_session`).

`host-call-emit-metric.hex` (0x000A `emit_metric`, args an `EmitMetricArgs`: the declared gauge `queue_depth`, value -5
as a `sint64` zigzag 9, kind 2) is the plugin-metric call of WP-D2-02 slice 7. The worker's runtime sends exactly these
bytes for `emit_gauge("queue_depth", -5)` (`nv-stx-plugin-sdk-rt` host tests), and the broker's reader reads the same
name, value and kind as prost does, allocating nothing (`ct_ext_84_extensions_cap`). Its OK answer is
`host-result-ok.hex` (an empty value).

`host-call-describe.hex` (0x0002 `describe`, args a `DescribeArgs` whose `source_handle` is the 17-byte `HandleRef`
kind 1, slot 0, generation 1, session tag 7) and `host-result-describe.hex` (its OK answer, value a `PermittedMetadata`:
bucket `b1`, key `k/1`, size 42, content type `text/csv`, `dataset-id` = `ds-42`) are the object-metadata call of S3.2
(WP-D2-02). The worker's mirror encodes the same values to the same bytes, and the broker's reader reads the same handle
from the `args` as prost does.

`host-call-read-range.hex` (0x0001 `read_range`, args a `ReadRangeArgs`: the same `HandleRef`, offset 4096 and len
65536) and `host-result-read-range.hex` (its OK answer on an 8,192-byte object, value a `ReadRangeValue`: len 4096, eof)
are the object-bytes call of S3.2 (WP-D2-02); the bytes follow the answer as `DATA` frames on the call's stream, the
last with `END_STREAM`. The worker's mirror encodes the same values to the same bytes, and the broker's reader reads the
same handle, offset and length from the `args` as prost does.

`host-call-begin-output.hex` (0x0003 `begin_output`, args a `BeginOutputArgs`: the Job `HandleRef` kind 3, slot 0,
generation 1, session tag 7; the grant sixteen `D8` bytes; key `.nvstx-derived/a.txt`; content type `text/plain`; the
worker's idempotency key thirty-two `1D` bytes),
`host-call-write-output.hex` (0x0004 `write_output`, args a `WriteOutputArgs`: output handle sixteen `0F` bytes, data
`world`) and `host-call-finish-output.hex` (0x0005 `finish_output`, args a `FinishOutputArgs`: the same handle and the
SHA-256 of `hello, world`, computed with `sha256sum`), with their OK answers `host-result-begin-output.hex` (a
`BeginOutputValue` carrying that handle), `host-result-write-output.hex` (a `WriteOutputValue`: offset 7, length 5) and
`host-result-finish-output.hex` (a `FinishOutputValue`: length 12), are the derived-output calls of the S3.2 output
methods (WP-D2-02). The worker's runtime sends exactly the three `HOST_CALL` bodies for those calls (`nv-stx-plugin-sdk-rt`
host tests), and the broker's reader reads the same fields from their `args` as prost does.

`ct_ext_21_message_golden_fixtures` (`crates/nv-stx-extension/tests/`) decodes every fixture and checks the
annotated field values. For the bodies a worker sends, it also holds the broker's allocation-free reader
(`nv-stx-extension::rpc::recv`, SEAM-16 0.13) to the same bytes: the reader agrees with prost on every field and on the
critical flag, and refuses exactly the `cap: over` fixtures. `proto_mirrors_are_identical` (same file) keeps the worker's copy in
`nv-stx-plugin-sdk-rt` byte-identical to the broker's, so both are held to these bytes. They are prototype
fixtures in the directory that WP-M0-18 task 2 (lane nv-stx) owns, and they are offered for adoption.

A commit that changes a fixture together with the codec must also bump the SEAM-16 version (F24).
