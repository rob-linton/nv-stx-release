# `nvwk/1` message-body golden fixtures (SEAM-16 0.3 §3.12.2, §3.12.5)

These are hand-assembled from the field numbers in `schemas/rpc/ext-worker/v1/{worker,hook}.proto` and annotated
field by field. They are not produced by the codec under test (M0 rule F24). Each `.hex` file holds:
- `# message:`: the message type;
- `# expect:`: `ok` (decodes and re-encodes byte for byte) or `mismatch` (decodes, but re-encoding differs because
  the bytes carry a field the `.proto` does not define);
- optionally `# critical: true` (the body carries an `extensions` entry with `critical = true`; a receiver must
  reject the frame, INV-EXT-75);
- hex bytes, with `#` comments.

`ct_ext_21_message_golden_fixtures` (`crates/nv-stx-extension/tests/`) decodes every fixture and checks the
annotated field values. `proto_mirrors_are_identical` (same file) keeps the worker's copy in
`nv-stx-plugin-sdk-rt` byte-identical to the broker's, so both are held to these bytes. They are prototype
fixtures in the directory that WP-M0-18 task 2 (lane nv-stx) owns, and they are offered for adoption.

A commit that changes a fixture together with the codec must also bump the SEAM-16 version (F24).
