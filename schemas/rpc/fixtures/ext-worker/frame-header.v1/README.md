# `nvwk/1` frame-header golden fixtures (SEAM-16 §3.12.1-§3.12.2)

Hand-assembled from the SEAM-16 header table (SEAM-08 §3.3 layout), annotated field by field, and not produced by the
codec under test (M0 rule F24). Each `.hex` file holds:
- an `# expect:` line, with `ok` or the rejection the decoder must return;
- an `# max_body:` line;
- hex bytes, with `#` comments.

The Rust test `ct_ext_21_frame_golden_fixtures` (`crates/nv-stx-extension/tests/`) decodes every fixture. Every `ok`
fixture must re-encode byte for byte.

A commit that changes a fixture together with the codec must also bump the SEAM-16 version (F24). SEAM-16 0.3 added
`valid-launch`, `valid-data-end-stream` and `end-stream-on-invoke`, and moved `undefined-flags` to bit `0x0002`,
because 0.3 defines `0x0001 END_STREAM` on `DATA`.
